(* certverify.sml

   Implementation of TLS_CERT_VERIFY (Track A2, Phase 3).

   Validates a server certificate chain to a caller-supplied trust anchor,
   purely and deterministically. The trust store, hostname, current time,
   and acceptable signature algorithms are all parameters, so the same
   inputs always produce the same accept/alert outcome on both MLton and
   Poly/ML. No network access.

   What is checked (RFC 5280 path validation + RFC 6125 name matching +
   RFC 8446 §4.2.3 signature_algorithms enforcement):
     - chain building from the leaf (chain[0]) up to a certificate that is,
       or is signed by, a `trust` entry,
     - validity window of every cert in the path contains `now`,
     - BasicConstraints CA=TRUE on every non-leaf cert, and
       pathLenConstraint is not exceeded at any CA link,
     - KeyUsage keyCertSign on every CA cert that has a KeyUsage extension,
       and digitalSignature on a leaf that has one,
     - ExtendedKeyUsage serverAuth on every cert that has an EKU extension
       (anyExtendedKeyUsage will do on an intermediate),
     - NameConstraints of every intermediate, on all certs below it: DNS
       names, IP addresses and permitted directory names. A name of another
       type that is constrained is refused,
     - no other critical extension is present, except certificate policies,
       policy mappings and inhibitAnyPolicy: with no policy asked for they
       cannot make a path fail (RFC 5280 §6.1.5),
     - no cert is signed with MD5 or SHA-1,
     - the leaf's signatureAlgorithm is in the caller's `sigAlgs` list,
     - signature verification up the chain via X509.verifySignature
       (RSA-PSS / PKCS#1 v1.5 through sml-rsa; ECDSA returns
       UnsupportedCertificate until sml-p256 lands in A4),
     - RFC 6125 hostname / SAN matching incl. leftmost-label wildcard.
   A trust anchor is trusted as it is, but its own name constraints do apply:
   its signature algorithm and its other extensions are not looked at.

   OCSP stapling (§4.4.2.1 `status_request`) is parsed-if-present but not
   enforced; CRL is deferred. The hook is `parseOcspStatus`, which returns
   the stapled bytes for the caller / J1 integrator. *)

structure TlsCertVerify :> TLS_CERT_VERIFY =
struct
  type trustStore = string list

  datatype result = Valid | Invalid of TlsAlert.alertDescription

  (* ------------------------------------------------------------------
     Time: convert an injected unix time (seconds since 1970-01-01T00:00:00Z)
     to the X509.time record so we can use X509.compareTime. Uses the
     well-known civil-from-days algorithm (Howard Hinnant), which is
     branch-light and identical on both compilers.
     ------------------------------------------------------------------ *)
  fun unixToTime (unix : int) : X509.time =
    let
      val days = unix div 86400        (* `div` floors, so this holds before 1970 *)
      val secsOfDay = unix mod 86400

      val z = days + 719468
      val era = z div 146097
      val doe = z - era * 146097            (* day of era, 0..146096 *)
      val yoe = (doe - doe div 1460 + doe div 36524 - doe div 146096) div 365
      val y = yoe + era * 400
      val doy = doe - (365 * yoe + yoe div 4 - yoe div 100)
      val mp = (5 * doy + 2) div 153        (* 0..11 *)
      val d = doy - (153 * mp + 2) div 5 + 1
      val m = if mp < 10 then mp + 3 else mp - 9
      val y = if m <= 2 then y + 1 else y
      val hour = secsOfDay div 3600
      val minute = (secsOfDay div 60) mod 60
      val second = secsOfDay mod 60
    in
      { year = y, month = m, day = d
      , hour = hour, minute = minute, second = second }
    end

  (* ------------------------------------------------------------------
     Hostname matching (RFC 6125).

     A certName is a single DNS name from the subjectAltName (or the CN
     fallback). Wildcards are allowed only in the LEFTMOST label and match
     exactly one (non-empty) label. Comparison is case-insensitive over
     ASCII. No partial-label wildcards (`f*.example.com`) are accepted:
     the wildcard must be the entire leftmost label (`*.example.com`).
     ------------------------------------------------------------------ *)
  fun toLower c =
    if c >= #"A" andalso c <= #"Z" then
      Char.chr (Char.ord c + (Char.ord #"a" - Char.ord #"A"))
    else c

  fun lower s = String.implode (List.map toLower (String.explode s))

  (* Split a dotted hostname into labels ("" -> []). *)
  fun splitDots s =
    let
      fun loop (acc, start, i) =
        if i >= String.size s then
          List.rev (String.substring (s, start, i - start) :: acc)
        else if String.sub (s, i) = #"." then
          loop (String.substring (s, start, i - start) :: acc, i + 1, i + 1)
        else loop (acc, start, i + 1)
    in
      if s = "" then [] else loop ([], 0, 0)
    end

  fun matchHostname {host, certName} : bool =
    let
      val h = lower host
      val n = lower certName
      val hLabels = splitDots h
      val nLabels = splitDots n
    in
      case nLabels of
          [] => false
        | (first :: rest) =>
            if first = "*" then
              (* Wildcard rules (RFC 6125 §6.4.3):
                 - the wildcard must be the entire leftmost label,
                 - it must match exactly one (non-empty) leftmost host label,
                 - the remaining labels must match exactly. *)
              (case hLabels of
                   [] => false
                 | (hFirst :: hRest) =>
                     hFirst <> ""
                     andalso List.length hRest = List.length rest
                     andalso ListPair.allEq (fn (a, b) => a = b) (hRest, rest))
            else
              (* Exact match: same number of labels, all equal. *)
              List.length hLabels = List.length nLabels
              andalso ListPair.allEq (fn (a, b) => a = b) (hLabels, nLabels)
    end

  (* ------------------------------------------------------------------
     Signature algorithm handling (RFC 8446 §4.2.3).

     The `sigAlgs` list is the caller's acceptable SignatureScheme values
     (16-bit). We map the certificate's X509.sigAlg to the corresponding
     scheme code(s) and check membership. Only RSA schemes are verifiable
     today; ECDSA schemes return UnsupportedCertificate (A4 wires sml-p256).
     ------------------------------------------------------------------ *)
  val schemeRsaPkcs1Sha256 = 0wx0401 : Word16.word
  val schemeRsaPkcs1Sha384 = 0wx0501 : Word16.word
  val schemeRsaPkcs1Sha512 = 0wx0601 : Word16.word
  (* RSASSA-PSS has one code per key type: rsae for an rsaEncryption issuer
     key, pss for an id-RSASSA-PSS one. The certificate's signatureAlgorithm
     is the same for both, so either code accepts it. *)
  val schemeRsaeSha256     = 0wx0804 : Word16.word
  val schemeRsaeSha512     = 0wx0806 : Word16.word
  val schemeRsaPssSha256   = 0wx0809 : Word16.word
  val schemeRsaPssSha384   = 0wx080a : Word16.word
  val schemeRsaPssSha512   = 0wx080b : Word16.word
  val schemeEcdsaSha256    = 0wx0403 : Word16.word
  val schemeEcdsaSha384    = 0wx0503 : Word16.word
  val schemeEcdsaSha512    = 0wx0603 : Word16.word

  (* Is the cert's signature algorithm acceptable, given the caller's
     sigAlgs list? Returns:
        SOME true   -> acceptable, RSA (verifiable now)
        SOME false  -> ECDSA (hook for A4; we report UnsupportedCertificate
                       at the verify step)
        NONE        -> not in the acceptable list (or unsupported family) *)
  fun sigAlgAcceptable (sigAlg, sigAlgs : Word16.word list) =
    let
      fun member x = List.exists (fn y => y = x) sigAlgs
    in
      case sigAlg of
          X509.Sha256WithRsa => SOME (member schemeRsaPkcs1Sha256)
        | X509.Sha384WithRsa => SOME (member schemeRsaPkcs1Sha384)
        | X509.Sha512WithRsa => SOME (member schemeRsaPkcs1Sha512)
        | X509.RsaPss {hash = Rsa.SHA256, ...} =>
            SOME (member schemeRsaeSha256 orelse member schemeRsaPssSha256)
        | X509.RsaPss {hash = Rsa.SHA1, ...} =>
            NONE   (* SHA-1 PSS is not acceptable in TLS 1.3 *)
        | X509.RsaPss {hash = Rsa.SHA512, ...} =>
            SOME (member schemeRsaeSha512 orelse member schemeRsaPssSha512)
        | X509.Sha1WithRsa => NONE   (* SHA-1 forbidden in TLS 1.3 *)
        | X509.EcdsaWithSha256 => SOME (member schemeEcdsaSha256)
        | X509.EcdsaWithSha384 => SOME (member schemeEcdsaSha384)
        | X509.EcdsaWithSha512 => SOME (member schemeEcdsaSha512)
        | X509.Ed25519Sig => NONE
        | X509.UnknownSigAlg _ => NONE
    end

  (* ------------------------------------------------------------------
     OCSP stapling hook (RFC 8446 §4.4.2.1).

     The `status_request` extension carries a stapled OCSP response for the
     leaf. We do not validate the OCSP response here (CRL/OCSP path is
     deferred per the brief); we expose a parser that returns the raw
     stapled bytes if present, so the J1 integrator can wire it in. *)
  fun parseOcspStatus (stapled : string) : string option =
    if String.size stapled = 0 then NONE else SOME stapled

  (* ------------------------------------------------------------------
     Helpers
     ------------------------------------------------------------------ *)

  (* Parse a DER blob into an X509.cert; returns NONE on malformed input
     rather than letting X509.X509 escape. *)
  fun tryParse der = SOME (X509.parse der) handle X509.X509 _ => NONE

  (* The same, keeping the DER beside the certificate: X509.cert does not
     expose it, and a trust anchor is recognised by it. *)
  fun tryParsePair der = Option.map (fn c => (der, c)) (tryParse der)

  (* Check that `now` falls within cert's validity window. *)
  fun validityOk (c, nowTime) =
    let val {notBefore, notAfter} = X509.validity c in
      X509.compareTime (notBefore, nowTime) <> GREATER
      andalso X509.compareTime (nowTime, notAfter) <> GREATER
    end

  (* Subject-name linkage: does `candidate` have the subject Name that
     `child` names as its issuer? We compare by the canonical nameToString
     rendering, which is stable across compilers. *)
  fun issuerMatches (child, candidate) =
    X509.nameToString (X509.subject candidate) =
    X509.nameToString (X509.issuer child)

  (* Is the presented certificate a trust anchor? Only if it is one byte for
     byte: anyone can make a self-signed certificate with the subject, issuer
     and serial number of a real anchor. *)
  fun isTrustAnchor (der, trust : trustStore) =
    List.exists (fn tDer => tDer = der) trust

  (* ------------------------------------------------------------------
     Extensions of a certificate in the path (RFC 5280 §4.2, §6.1).

     The values the checks below need are read here from the raw DER.
     ------------------------------------------------------------------ *)
  exception Der

  (* The (identifier octet, contents) pairs that make up `s`. *)
  fun elements s =
    let
      val n = String.size s
      fun at i = if i < n then Char.ord (String.sub (s, i)) else raise Der
      fun loop (i, acc) =
        if i = n then List.rev acc
        else
          let
            val b = at (i + 1)
            val (len, start) =
              if b < 128 then (b, i + 2)
              else if b = 129 then (at (i + 2), i + 3)
              else if b = 130 then (at (i + 2) * 256 + at (i + 3), i + 4)
              else if b = 131 then
                (at (i + 2) * 65536 + at (i + 3) * 256 + at (i + 4), i + 5)
              else raise Der
          in
            if len > n - start then raise Der
            else loop (start + len, (at i, String.substring (s, start, len)) :: acc)
          end
    in
      loop (0, [])
    end

  (* The elements of the one SEQUENCE that `s` holds. *)
  fun sequence s = case elements s of [(0x30, c)] => elements c | _ => raise Der

  (* GeneralName identifier octets (RFC 5280 §4.2.1.6). *)
  val gnEmail = 0x81  val gnDns = 0x82  val gnDirectory = 0xA4  val gnIp = 0x87

  (* A GeneralName must have one of the nine identifier octets: with another
     one it would escape the constraints on its type. *)
  fun generalName (n as (t, _)) =
    if List.exists (fn x => x = t)
         [0xA0, 0x81, 0x82, 0xA3, 0xA4, 0xA5, 0x86, 0x87, 0x88]
    then n else raise Der

  (* A Name as a list of RDNs whose parts compare with `=`. Text in the
     usual ASCII-compatible string types is compared without regard to the
     type, case or extra spaces (RFC 5280 §7.1). *)
  fun rdns name =
    let
      fun text v = String.concatWith " " (String.tokens (fn c => c = #" ") (lower v))
      fun value (t, v) =
        if t = 12 orelse t = 19 orelse t = 22 then (0, text v) else (t, v)
      fun attribute (0x30, a) =
            (case elements a of [(6, oid), v] => (oid, value v) | _ => raise Der)
        | attribute _ = raise Der
      fun rdn (0x31, r) = List.map attribute (elements r)
        | rdn _ = raise Der
    in
      List.map rdn (sequence name)
    end

  (* The DER of the subject Name: X509.subject does not keep the RDNs. *)
  fun subjectDer c =
    let
      val fields = sequence (X509.tbsCertificateDer c)
      val fields = case fields of (0xA0, _) :: r => r | _ => fields
      val (t, name) = List.nth (fields, 4) handle Subscript => raise Der
      fun len n = if n < 128 then [n]
                  else if n < 256 then [129, n]
                  else if n < 65536 then [130, n div 256, n mod 256]
                  else raise Der
    in
      String.implode (List.map Char.chr (t :: len (String.size name))) ^ name
    end

  val oidKeyUsage         = [2,5,29,15]
  val oidSubjectAltName   = [2,5,29,17]
  val oidBasicConstraints = [2,5,29,19]
  val oidNameConstraints  = [2,5,29,30]
  val oidExtKeyUsage      = [2,5,29,37]
  (* certificatePolicies, policyMappings, inhibitAnyPolicy. No caller asks for
     a policy, so only policyConstraints could make a path fail. *)
  val oidsPolicy = [[2,5,29,32], [2,5,29,33], [2,5,29,54]]

  fun altNames c =
    case X509.findExtension c oidSubjectAltName of
        NONE => []
      | SOME {value, ...} => List.map generalName (sequence value)

  (* The (permitted, excluded) subtrees of a nameConstraints value.
     `minimum` must be 0 and `maximum` absent (RFC 5280 §4.2.1.10). *)
  fun nameConstraints value =
    let
      fun base (0x30, s) =
            (case elements s of
                 [b] => b
               | [b, (0x80, "\000")] => b
               | _ => raise Der)
        | base _ = raise Der
      fun check (b as (t, v)) =
        if t = gnIp andalso String.size v <> 8 andalso String.size v <> 32
        then raise Der else b
      fun subtrees s = List.map (check o generalName o base) (elements s)
    in
      case sequence value of
          [(0xA0, p)] => (subtrees p, [])
        | [(0xA1, e)] => ([], subtrees e)
        | [(0xA0, p), (0xA1, e)] => (subtrees p, subtrees e)
        | _ => raise Der
    end

  (* Is every extension one that is checked here, or else not critical? One
     that is checked must also be readable and appear once: the X509
     accessors take an unreadable one for an absent one. *)
  fun extensionsKnown c =
    let
      val exts = X509.extensions c
      fun once oid = List.length (List.filter (fn e => #oid e = oid) exts) = 1
      fun ok {oid, critical, value} =
        if oid = oidBasicConstraints then
          once oid andalso Option.isSome (X509.basicConstraints c)
        else if oid = oidKeyUsage then once oid andalso not (null (X509.keyUsage c))
        else if oid = oidExtKeyUsage then
          once oid andalso not (null (X509.extKeyUsage c))
        else if oid = oidSubjectAltName then once oid andalso not (null (altNames c))
        else if oid = oidNameConstraints then
          once oid andalso (ignore (nameConstraints value); true)
        else not critical orelse List.exists (fn p => p = oid) oidsPolicy
    in
      List.all ok exts handle Der => false
    end

  (* A signature with a broken hash (RFC 8446 §4.4.2.4). The other MD5 and
     SHA-1 algorithms are not known to X509 and so never verify. *)
  fun weakSignature c =
    case X509.signatureAlg c of
        X509.Sha1WithRsa => true
      | X509.RsaPss {hash = Rsa.SHA1, ...} => true
      | X509.UnknownSigAlg [1,2,840,113549,1,1,4] => true   (* MD5 *)
      | _ => false

  fun dropDot s =
    if String.isSuffix "." s then String.substring (s, 0, String.size s - 1) else s

  (* Is the DNS name in the subtree: the base itself, or labels added on its
     left? A base that starts with a dot leaves out the domain itself. *)
  fun dnsWithin (name, base) =
    base = "" orelse name = base
    orelse String.isSuffix (if String.isPrefix "." base then base else "." ^ base) name

  (* Could a wildcard name stand for the base? *.a.com does for www.a.com, and
     matchHostname lets a lone * stand for any single label. *)
  fun wildcardCovers (name, base) =
    (name = "*" orelse String.isPrefix "*." name)
    andalso String.extract (name, 1, NONE)
            = Substring.string (Substring.dropl (fn c => c <> #".") (Substring.full base))

  fun ipWithin (addr, base) =
    let
      val n = String.size addr
      fun byte (s, i) = Word8.fromInt (Char.ord (String.sub (s, i)))
      fun same i = Word8.andb (Word8.xorb (byte (addr, i), byte (base, i)),
                               byte (base, n + i)) = 0w0
      fun loop i = i = n orelse (same i andalso loop (i + 1))
    in
      String.size base = 2 * n andalso loop 0
    end

  fun isPrefixOf ([], _) = true
    | isPrefixOf (x :: xs, y :: ys) = x = y andalso isPrefixOf (xs, ys)
    | isPrefixOf _ = false

  (* Does the name (type, contents) satisfy the constraints? A name of a type
     that is constrained but not implemented here does not. *)
  fun nameAllowed (permitted, excluded) (ty, name) =
    let
      fun ofType bs = List.mapPartial (fn (t, b) => if t = ty then SOME b else NONE) bs
      val dns = dropDot (lower name)
      fun dnsBase b = dropDot (lower b)
      fun isPermitted b =
        if ty = gnDns then b <> "." andalso dnsWithin (dns, dnsBase b)
        else if ty = gnIp then ipWithin (name, b)
        else if ty = gnDirectory then isPrefixOf (rdns b, rdns name)
        else false
      fun isExcluded b =
        if ty = gnDns then
          dnsWithin (dns, dnsBase b) orelse wildcardCovers (dns, dnsBase b)
        else if ty = gnIp andalso (String.size name = 4 orelse String.size name = 16)
        then ipWithin (name, b)
        else true
      val permitted = ofType permitted
    in
      not (List.exists isExcluded (ofType excluded))
      andalso (null permitted orelse List.exists isPermitted permitted)
    end

  (* An IP address written as text: no top-level domain is all digits. *)
  fun isIpText s =
    CharVector.exists (fn c => c = #":") s
    orelse CharVector.all Char.isDigit
             (Substring.string (Substring.taker (fn c => c <> #".")
                                                (Substring.full (dropDot s))))

  (* The names of a certificate that constraints apply to: the subject, its
     emailAddress attributes, and the subjectAltName. *)
  fun constrainedNames c =
    (if null (X509.subject c) then [] else [(gnDirectory, subjectDer c)])
    @ List.mapPartial
        (fn {oid, value} =>
           if oid = [1,2,840,113549,1,9,1] then SOME (gnEmail, value) else NONE)
        (X509.subject c)
    @ altNames c

  (* The nameConstraints of `ca`, critical or not, against `names`. The number
     of comparisons is limited, since a server chooses both lists. *)
  val maxComparisons = 1000000
  fun constraintsHold (ca, names) =
    let
      fun holds {oid, critical = _ : bool, value} =
        oid <> oidNameConstraints orelse
        let val (permitted, excluded) = nameConstraints value
        in
          List.length names
            <= maxComparisons div (List.length permitted + List.length excluded + 1)
          andalso List.all (nameAllowed (permitted, excluded)) names
        end
    in
      List.all holds (X509.extensions ca) handle Der => false
    end

  (* ------------------------------------------------------------------
     Path building + validation.

     Walks from the leaf up; at each step:
        - check the current cert's validity against `now`,
        - if the current cert is a trust anchor (the same DER), accept,
        - otherwise check its signature algorithm, extensions and name
          constraints, find an issuer in the trust store or the remaining
          intermediates, check CA / KeyUsage / pathLen, verify the
          signature, and recurse.

     The trust store comes first: a server may send its root cross-signed by
     an older one, with a SHA-1 signature or by a root no longer trusted.

     pathLen accounting (RFC 5280 §6.1.4): a CA with pathLenConstraint = k
     may have at most k non-self-issued intermediate certificates below it
     in the path. `intermediatesBelow` = number of non-self-issued CA certs
     strictly between the leaf (exclusive) and the current cert (exclusive).
     When we arrive at `cur`, if `cur` has pathLenConstraint = k, we require
     `intermediatesBelow <= k`. When we recurse from `cur` to `iss`, if
     `cur` is a non-leaf CA (and not self-issued), it counts as one
     intermediate below `iss`, so we increment.
     ------------------------------------------------------------------ *)
  (* The leaf-only gate, applied once we have reached a trust anchor. *)
  fun leafGate {hostOk, ekuOk, leafSigOk} =
    if not leafSigOk then Invalid TlsAlert.BadCertificate
    else if not ekuOk then Invalid TlsAlert.BadCertificate
    else if not hostOk then Invalid TlsAlert.UnrecognizedName
    else Valid

  fun verifyChain {chain, trust, hostname, now, sigAlgs} : result =
    case chain of
        [] => Invalid TlsAlert.BadCertificate
      | leafDer :: restDers =>
          (case tryParse leafDer of
               NONE => Invalid TlsAlert.BadCertificate
             | SOME leaf =>
                 let
                   val restCerts = List.mapPartial tryParsePair restDers
                   val trustCerts = List.mapPartial tryParse trust
                   val nowTime = unixToTime now

                   (* Leaf-only checks (computed once, applied at the gate). *)
                   val sanNames = X509.dnsNames leaf
                   val cnNames =
                     case X509.commonName (X509.subject leaf) of
                         SOME cn => [cn]
                       | NONE => []
                   val namesToCheck =
                     if null sanNames then cnNames else sanNames
                   val hostOk =
                     List.exists
                       (fn nm =>
                          matchHostname {host = hostname, certName = nm})
                       namesToCheck
                   val ekus = X509.extKeyUsage leaf
                   val ekuOk =
                     null ekus orelse
                     List.exists (fn p => p = "serverAuth") ekus
                   val leafSigOk =
                     case sigAlgAcceptable (X509.signatureAlg leaf, sigAlgs) of
                         SOME true => true
                       | SOME false => false   (* ECDSA unsupported until A4 *)
                       | NONE => false

                   (* What the name constraints above the leaf apply to: also
                      the names it is matched by when those are not in the
                      subjectAltName. *)
                   fun leafNames () =
                     constrainedNames leaf
                     @ List.map (fn n => (gnDns, n)) namesToCheck
                     @ List.mapPartial
                         (fn n => if isIpText n then SOME (gnIp, "") else NONE)
                         namesToCheck

                   (* The checks on a certificate that is not an anchor.
                      `names` are those of the certificates below it. *)
                   fun certProblem (c, isLeaf, names) =
                     let
                       val eku = X509.extKeyUsage c
                       fun has (x, xs) = List.exists (fn y => y = x) xs
                     in
                       if weakSignature c then SOME TlsAlert.BadCertificate
                       else if not (extensionsKnown c) then
                         SOME TlsAlert.UnsupportedCertificate
                       else if isLeaf then
                         if null (X509.keyUsage c)
                            orelse has ("digitalSignature", X509.keyUsage c)
                         then NONE else SOME TlsAlert.BadCertificate
                       else if (null eku orelse has ("serverAuth", eku)
                                orelse has ("2.5.29.37.0", eku))
                               andalso constraintsHold (c, names)
                       then NONE
                       else SOME TlsAlert.BadCertificate
                     end

                   (* `intermediatesBelow` counts non-self-issued CA certs
                      strictly between the leaf and `cur` (exclusive). *)
                   fun loop ((curDer, cur), remaining, fuel, isLeaf,
                             intermediatesBelow, names) =
                     if fuel <= 0 then
                       Invalid TlsAlert.UnknownCa
                     else if not (validityOk (cur, nowTime)) then
                       Invalid TlsAlert.CertificateExpired
                     else
                       (* pathLen check: if `cur` has pathLenConstraint = k,
                          at most k non-self-issued intermediates may be
                          below it. *)
                       let
                         val curBc = X509.basicConstraints cur
                         val curPathLen =
                           case curBc of
                               SOME {pathLen = SOME k, ...} => SOME k
                             | _ => NONE
                         val pathLenOk =
                           case curPathLen of
                               SOME k => intermediatesBelow <= k
                             | NONE => true
                       in
                         if not pathLenOk then
                           Invalid TlsAlert.BadCertificate
                         else if isTrustAnchor (curDer, trust) then
                           (* Reached a trust anchor. Verify its self-signature
                              for defense in depth, then apply the leaf gate. A
                              leaf that is itself the anchor may be signed with
                              any algorithm (RFC 8446 §4.4.2.2). *)
                           if not (isLeaf orelse constraintsHold (cur, names))
                           then Invalid TlsAlert.BadCertificate
                           else
                           (case X509.verifySelfSigned cur of
                                X509.Verified =>
                                  leafGate {hostOk = hostOk, ekuOk = ekuOk,
                                            leafSigOk = isLeaf orelse leafSigOk}
                              | X509.Failed =>
                                  Invalid TlsAlert.UnknownCa
                              | X509.Unsupported _ =>
                                  Invalid TlsAlert.UnsupportedCertificate)
                         else
                         case certProblem (cur, isLeaf, names) of
                           SOME alert => Invalid alert
                         | NONE =>
                           let
                             val anchors =
                               List.filter (fn t => issuerMatches (cur, t))
                                           trustCerts
                             fun signedBy t =
                               X509.isCA t andalso validityOk (t, nowTime)
                               andalso X509.verifySignature
                                         {cert = cur, issuer = t} = X509.Verified
                             val interIssuer =
                               List.find (fn (_, c) => issuerMatches (cur, c))
                                         remaining
                             (* An anchor that did not sign `cur` is kept only
                                when there is no other issuer to try. *)
                             val trustIssuer =
                               case (List.find signedBy anchors, interIssuer) of
                                   (NONE, NONE) => List.find (fn _ => true) anchors
                                 | (found, _) => found
                             val selfIssued =
                               X509.nameToString (X509.subject cur)
                               = X509.nameToString (X509.issuer cur)
                             (* Constraints skip self-issued intermediates
                                (RFC 5280 §6.1.3). *)
                             fun namesBelow () =
                               if isLeaf then leafNames ()
                               else if selfIssued then names
                               else constrainedNames cur @ names
                             (* `cur` becomes an intermediate below its issuer
                                if it is a non-leaf CA. *)
                             val newIntermediatesBelow =
                               if (not isLeaf) andalso X509.isCA cur
                                  andalso not selfIssued
                               then intermediatesBelow + 1
                               else intermediatesBelow
                           in
                             case (interIssuer, trustIssuer) of
                                 (SOME (issDer, iss), NONE) =>
                                   let
                                     val ca = X509.isCA iss
                                     val ku = X509.keyUsage iss
                                     val hasKeyCertSign =
                                       null ku orelse
                                       List.exists (fn k => k = "keyCertSign") ku
                                   in
                                     if not ca then
                                       Invalid TlsAlert.UnknownCa
                                     else if not hasKeyCertSign then
                                       Invalid TlsAlert.BadCertificate
                                     else if not (validityOk (iss, nowTime))
                                     then
                                       Invalid TlsAlert.CertificateExpired
                                     else
                                       (case X509.verifySignature
                                              {cert = cur, issuer = iss} of
                                            X509.Verified =>
                                              loop
                                                ((issDer, iss),
                                                 List.filter
                                                   (fn (_, c) =>
                                                      not (issuerMatches (cur, c)))
                                                   remaining,
                                                 fuel - 1, false,
                                                 newIntermediatesBelow,
                                                 namesBelow ())
                                          | X509.Failed =>
                                              Invalid TlsAlert.DecryptError
                                          | X509.Unsupported _ =>
                                              Invalid
                                                TlsAlert.UnsupportedCertificate)
                                   end
                               | (_, SOME iss) =>
                                   let
                                     val ca = X509.isCA iss
                                     val ku = X509.keyUsage iss
                                     val hasKeyCertSign =
                                       null ku orelse
                                       List.exists
                                         (fn k => k = "keyCertSign") ku
                                     (* The anchor's own path length
                                        limit and name constraints, as
                                        when it is sent. *)
                                     val pathLenOk =
                                       case X509.basicConstraints iss of
                                           SOME {pathLen = SOME k, ...} =>
                                             newIntermediatesBelow <= k
                                         | _ => true
                                   in
                                     if not ca then
                                       Invalid TlsAlert.UnknownCa
                                     else if not (hasKeyCertSign andalso pathLenOk
                                                  andalso constraintsHold
                                                            (iss, namesBelow ()))
                                     then Invalid TlsAlert.BadCertificate
                                     else if not (validityOk (iss, nowTime))
                                     then
                                       Invalid TlsAlert.CertificateExpired
                                     else
                                       (case X509.verifySignature
                                              {cert = cur, issuer = iss} of
                                            X509.Verified =>
                                              leafGate
                                                {hostOk = hostOk,
                                                 ekuOk = ekuOk,
                                                 leafSigOk = leafSigOk}
                                          | X509.Failed =>
                                              Invalid TlsAlert.DecryptError
                                          | X509.Unsupported _ =>
                                              Invalid
                                                TlsAlert.UnsupportedCertificate)
                                   end
                               | (NONE, NONE) =>
                                   (* No issuer found anywhere -> chain does
                                      not lead to a trust anchor. *)
                                   Invalid TlsAlert.UnknownCa
                           end
                       end
                 in
                   loop ((leafDer, leaf), restCerts, List.length chain + 2, true, 0, [])
                   handle Der => Invalid TlsAlert.BadCertificate
                 end)
end
