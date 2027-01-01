(* pem.sml

   PEM (RFC 7468) encode/decode over Base64 (from the vendored sml-codec). *)

structure Pem :> PEM =
struct
  exception Pem of string

  type block = {label:string, der:string}

  datatype error =
      UnterminatedBlock of string
    | LabelMismatch of {beginLabel:string, endLabel:string}
    | NestedBegin of string
    | InvalidBody of string
    | InvalidLabel of string
    | Layout of {label:string, reason:string}
    | BadBoundary of string

  type located = {line:int, error:error}

  datatype ('a, 'e) result = Ok of 'a | Error of 'e

  datatype mode = Strict | Standard | Lax

  val beginPre = "-----BEGIN "
  val endPre   = "-----END "
  val suffix   = "-----"
  val newline  = "\n"

  (* Split a Base64 string into chunks of at most 64 columns. *)
  fun chunk64 s =
    let
      val n = String.size s
      fun go i acc =
        if i >= n then List.rev acc
        else
          let val len = if n - i < 64 then n - i else 64
          in go (i + len) (String.substring (s, i, len) :: acc) end
    in
      go 0 []
    end

  (* RFC 7468 labels are printable ASCII; a line break in one would forge or
     break a boundary. *)
  fun printable label =
    List.all (fn c => c >= #" " andalso c <= #"~") (String.explode label)

  (* The label rule of RFC 7468 section 3, figure 1, in words: a label is
     empty, or is made of label characters (printable ASCII 0x21-0x7E other
     than the hyphen) with at most one separator, a space or a hyphen,
     between two of them. So no separator comes first, last or doubled. *)
  fun validLabel label =
    let
      val n = String.size label
      fun isSep c = c = #" " orelse c = #"-"
      fun isLabelChar c = c >= #"!" andalso c <= #"~" andalso c <> #"-"
      (* prevSep: the previous character was a separator (or there is none) *)
      fun go (i, prevSep) =
        if i >= n then not prevSep
        else
          let val c = String.sub (label, i)
          in
            if isLabelChar c then go (i + 1, false)
            else isSep c andalso not prevSep andalso go (i + 1, true)
          end
    in
      n = 0 orelse go (0, true)
    end

  fun errorToString e =
    case e of
        UnterminatedBlock label => "BEGIN " ^ label ^ " without matching END"
      | LabelMismatch {beginLabel, endLabel} =>
          "END label mismatch: BEGIN " ^ beginLabel ^ " vs END " ^ endLabel
      | NestedBegin label => "nested BEGIN inside block " ^ label
      | InvalidBody label => "invalid Base64 body in block " ^ label
      | InvalidLabel label =>
          if printable label
          then "label is not an RFC 7468 label: " ^ label
          else "label contains a non-printable or non-ASCII character"
      | Layout {label, reason} => reason ^ " in block " ^ label
      | BadBoundary line => "boundary line outside a block is not a BEGIN line: " ^ line

  fun checkLabel label =
    if printable label then ()
    else raise Pem (errorToString (InvalidLabel label))

  fun encodeEol eol {label, der} =
    let
      val () = checkLabel label
      val body = chunk64 (Base64.encode der)
      val lines =
        (beginPre ^ label ^ suffix) :: body @ [endPre ^ label ^ suffix]
    in
      String.concat (List.map (fn l => l ^ eol) lines)
    end

  fun encode b = encodeEol newline b
  fun encodeCRLF b = encodeEol "\r\n" b
  fun encodeMany bs = String.concat (List.map encode bs)
  fun encodeBytes {label, der} =
    encode {label = label, der = Byte.bytesToString der}

  (* A boundary line is `<pre><label><suffix>`; return the label if it
     matches, else NONE. *)
  fun boundaryLabel pre line =
    let
      val plen = String.size pre
      val slen = String.size suffix
    in
      if String.size line >= plen + slen
         andalso String.isPrefix pre line
         andalso String.isSuffix suffix line
      then SOME (String.substring (line, plen, String.size line - plen - slen))
      else NONE
    end

  val beginLabel = boundaryLabel beginPre
  val endLabel   = boundaryLabel endPre

  (* RFC 7468 section 2: "blank" (ABNF WSP) is SP and HT; "whitespace" (W)
     adds VT, FF, CR and LF. CR and LF never reach these tests: they end
     lines. *)
  fun isBlank c = c = #" " orelse c = #"\t"
  fun isSpace c = isBlank c orelse c = #"\v" orelse c = #"\f"

  fun isBase64Char c =
    Char.isAlphaNum c orelse c = #"+" orelse c = #"/"

  (* Decode a block body: whitespace is skipped, then only the standard
     alphabet followed by at most two `=` is allowed. (Base64.decode alone
     would also take the URL alphabet and drop `=` anywhere.) *)
  fun decodeBody body =
    let
      val text = String.concat (String.tokens isSpace body)
      val pad = Substring.string
                  (Substring.dropl isBase64Char (Substring.full text))
    in
      if pad = "" orelse pad = "=" orelse pad = "=="
      then Base64.decode text
      else NONE
    end

  (* ---- Body checks ------------------------------------------------------

     A body is the list of its lines in order, each with its line number and
     its text without the line ending. *)

  (* The line to blame when `decodeBody` rejects a body: the first line with
     a character the lax grammar (RFC 7468 figure 2) has no place for, or
     `endLine` when every character is fine and only the length is wrong. *)
  fun badBodyLine (body, endLine) =
    let
      (* NONE on a bad character, else the number of `=` seen so far *)
      fun scanLine (t, pads) =
        let
          val n = String.size t
          fun go (i, p) =
            if i >= n then SOME p
            else
              let val c = String.sub (t, i)
              in
                if isSpace c then go (i + 1, p)
                else if c = #"=" then
                  if p >= 2 then NONE else go (i + 1, p + 1)
                else if isBase64Char c andalso p = 0 then go (i + 1, p)
                else NONE
              end
        in
          go (0, pads)
        end
      fun lines ([], _) = endLine
        | lines ((ln, t) :: rest, p) =
            (case scanLine (t, p) of
                 NONE => ln
               | SOME p' => lines (rest, p'))
    in
      lines (body, 0)
    end

  fun rtrim t = Substring.string (Substring.dropr isBlank (Substring.full t))
  fun ltrim t = Substring.string (Substring.dropl isBlank (Substring.full t))
  fun hasSpace t = CharVector.exists isSpace t
  fun hasPad t = CharVector.exists (fn c => c = #"=") t

  (* The body rules of RFC 7468 section 3, figure 1, in words (a character
     outside the Base64 alphabet counts as an ordinary character here;
     `finish` reports it):
     - after the BEGIN line, any run of line endings, spaces and tabs;
     - then Base64 lines: one or more Base64 characters, optional spaces
       and tabs, a line ending;
     - then one final line: zero or more Base64 characters, then no
       padding, `=`, `==`, or `=` with the second `=` alone on the next
       line, each followed by optional spaces and tabs and a line ending;
     - then the END line.
     NONE if the body fits, else the offending line and the reason.
     States: 0 in the Base64 lines, 1 after a line ending in a single `=`
     (a line holding the second `=` may follow), 2 after the final line. *)
  fun standardLayout body =
    let
      (* blank lines, and blanks before the first character *)
      fun dropLeading [] = []
        | dropLeading ((ln, t) :: rest) =
            if CharVector.all isBlank t then dropLeading rest
            else (ln, ltrim t) :: rest
      fun pads t =
        CharVector.foldl (fn (c, k) => if c = #"=" then k + 1 else k) 0 t
      fun go ([], _) = NONE
        | go ((ln, raw) :: rest, st) =
            let val t = rtrim raw
            in
              if st = 2
              then SOME (ln, "text or blank line after the end of the Base64 body")
              else if t = "" then
                if st = 0 then go (rest, 2)
                else SOME (ln, "blank line between the padding characters")
              else if hasSpace t
              then SOME (ln, "whitespace inside a Base64 line")
              else if st = 1 then go (rest, 2)
              else go (rest, if pads t >= 2 then 2 else pads t)
            end
    in
      go (dropLeading body, 0)
    end

  (* Value of a Base64 character (RFC 4648 table 1). *)
  fun base64Value c =
    if c >= #"A" andalso c <= #"Z" then Char.ord c - 65
    else if c >= #"a" andalso c <= #"z" then Char.ord c - 71
    else if c >= #"0" andalso c <= #"9" then Char.ord c + 4
    else if c = #"+" then 62
    else 63

  (* The body rules of RFC 7468 section 3, figure 3, in words: zero or more
     full lines of exactly 64 Base64 characters, then one last line of 1 to
     16 groups of four, where the last group is four Base64 characters,
     three and `=`, or two and `==`; every line ends in a line ending and
     holds nothing else. Added here, from RFC 4648 section 3.5: the bits of
     the last character that encode nothing must be zero.

     Two rules, each blaming the first line that breaks it; the earlier of
     the two lines is returned (the whitespace rule on a tie):
       whitespace  no blank line, no whitespace in a line
       shape       of the lines that are not all whitespace, every one but
                   the last is 64 characters without `=`, and the last is a
                   multiple of 4 up to 64 with zero spare bits
     The body need not satisfy figure 2: a character outside the Base64
     alphabet counts as an ordinary character here (`finish` reports it). *)
  fun strictLayout (body, endLine) =
    let
      fun firstWs [] = NONE
        | firstWs ((ln, t) :: rest) =
            if t = "" then SOME (ln, "blank line in the Base64 body")
            else if hasSpace t then SOME (ln, "whitespace in the Base64 body")
            else firstWs rest
      (* t is not empty *)
      fun last (ln, t) =
        let
          val n = String.size t
          val p = if n >= 2 andalso String.sub (t, n - 2) = #"=" then 2
                  else if String.sub (t, n - 1) = #"=" then 1
                  else 0
          (* only used when n is a multiple of 4, so n - p - 1 >= 1 *)
          fun spare () = base64Value (String.sub (t, n - p - 1))
        in
          if n > 64 then SOME (ln, "Base64 line longer than 64 characters")
          else if n mod 4 <> 0
          then SOME (ln, "last Base64 line is not padded to a multiple of 4 characters")
          else if (p = 1 andalso spare () mod 4 <> 0)
                  orelse (p = 2 andalso spare () mod 16 <> 0)
          then SOME (ln, "non-zero unused bits before the padding")
          else NONE
        end
      fun shape [] = NONE
        | shape [l] = last l
        | shape ((ln, t) :: rest) =
            if String.size t <> 64
            then SOME (ln, "Base64 line is not 64 characters")
            else if hasPad t
            then SOME (ln, "padding before the last Base64 line")
            else shape rest
      val ws = firstWs body
      val sh =
        if null body then SOME (endLine, "empty Base64 body")
        else shape (List.filter (fn (_, t) => not (CharVector.all isSpace t)) body)
    in
      case (ws, sh) of
          (SOME (a, _), SOME (b, _)) => if b < a then sh else ws
        | (NONE, _) => sh
        | _ => ws
    end

  (* Everything known about a block once its END line is reached. `Clean`
     means no blanks after the boundary; `endEol` that the END line has a
     line ending.

     Lax has one check, the Base64 body. Standard and Strict have several,
     each blaming one line; the fault on the earliest line is reported, and
     of two on the same line the one listed first below. *)
  fun finish mode {label, beginLine, beginClean, body, endLine, endClean, endEol} =
    let
      fun lay (line, reason) = (line, Layout {label = label, reason = reason})
      fun whenever (cond, fault) = if cond then [fault] else []
      val decoded = decodeBody (String.concat (List.map #2 body))
      val badLabel =
        whenever (not (validLabel label), (beginLine, InvalidLabel label))
      val badBody =
        case decoded of
            NONE => [(badBodyLine (body, endLine), InvalidBody label)]
          | SOME _ => []
      val faults =
        case mode of
            Lax => badBody
          | Standard =>
              badLabel @ badBody
              @ (case standardLayout body of SOME bad => [lay bad] | NONE => [])
          | Strict =>
              badLabel
              @ whenever (not beginClean,
                          lay (beginLine, "whitespace after the BEGIN boundary"))
              @ badBody
              @ (case strictLayout (body, endLine) of
                     SOME bad => [lay bad]
                   | NONE => [])
              @ whenever (not endClean,
                          lay (endLine, "whitespace after the END boundary"))
              @ whenever (not endEol,
                          lay (endLine, "no line ending after the END boundary"))
      fun earlier (f as (line, _), best as (bestLine, _)) =
        if line < bestLine then f else best
      fun report (line, e) = Error {line = line, error = e}
    in
      case (faults, decoded) of
          (f :: fs, _) => report (List.foldl earlier f fs)
        | ([], SOME der) => Ok der
        | ([], NONE) => report (endLine, InvalidBody label)
    end

  (* ---- Scanner ----------------------------------------------------------

     One step of decoding the first `n` characters of `s`: from `pos`, the
     start of line number `line`, skip to the next BEGIN line and read that
     block. The position and line number in the result are where the next
     step starts. Nothing is copied but the lines of the block. *)
  datatype step =
      Done
    | Got of block * int * int
    | Bad of located * int * int

  val beginMark = "-----BEGIN "
  val endMark   = "-----END "

  fun next mode (s, n) (pos0, line0) =
    let
      val strict = (case mode of Strict => true | _ => false)

      (* The line starting at i < n: (end of its text, start of the next
         line, whether it has a line ending). eol = CRLF / CR / LF. *)
      fun lineAt i =
        let
          fun go j =
            if j >= n then (j, j, false)
            else
              case String.sub (s, j) of
                  #"\n" => (j, j + 1, true)
                | #"\r" =>
                    if j + 1 < n andalso String.sub (s, j + 1) = #"\n"
                    then (j, j + 2, true)
                    else (j, j + 1, true)
                | _ => go (j + 1)
        in
          go i
        end

      (* Blanks after a boundary are not significant. *)
      fun trimmed (i, e) =
        Substring.string
          (Substring.dropr isBlank (Substring.substring (s, i, e - i)))

      (* Outside any block: skip explanatory text until the next BEGIN. *)
      fun outside (i, ln) =
        if i >= n then Done
        else
          let
            val (e, nx, _) = lineAt i
            val t = trimmed (i, e)
          in
            case beginLabel t of
                SOME label =>
                  inside (label, ln, String.size t = e - i, [], nx, ln + 1)
              | NONE =>
                  (* Strict: a line that is not a BEGIN line but holds the
                     start of a boundary is not explanatory text *)
                  if strict
                     andalso
                     let val raw = Substring.substring (s, i, e - i)
                     in Substring.isSubstring beginMark raw
                        orelse Substring.isSubstring endMark raw
                     end
                  then Bad ({line = ln,
                             error = BadBoundary (String.substring (s, i, e - i))},
                            nx, ln + 1)
                  else outside (nx, ln + 1)
          end

      (* Inside a block: accumulate body lines until the matching END. *)
      and inside (label, beginLine, beginClean, body, i, ln) =
        if i >= n
        then Bad ({line = beginLine, error = UnterminatedBlock label}, n, ln)
        else
          let
            val (e, nx, eol) = lineAt i
            val t = trimmed (i, e)
          in
            case endLabel t of
                SOME other =>
                  if other <> label
                  then Bad ({line = ln,
                             error = LabelMismatch {beginLabel = label,
                                                    endLabel = other}},
                            nx, ln + 1)
                  else
                    (case finish mode
                            {label = label, beginLine = beginLine,
                             beginClean = beginClean, body = List.rev body,
                             endLine = ln, endClean = String.size t = e - i,
                             endEol = eol} of
                         Ok der => Got ({label = label, der = der}, nx, ln + 1)
                       | Error bad => Bad (bad, nx, ln + 1))
              | NONE =>
                  (case beginLabel t of
                       (* resume at this BEGIN: it opens the next block *)
                       SOME _ =>
                         Bad ({line = ln, error = NestedBegin label}, i, ln)
                     | NONE =>
                         inside (label, beginLine, beginClean,
                                 (ln, String.substring (s, i, e - i)) :: body,
                                 nx, ln + 1))
          end
    in
      outside (pos0, line0)
    end

  (* ---- Decoders --------------------------------------------------------- *)

  fun decodeResultWith mode s =
    let
      fun loop (at, acc) =
        case next mode (s, String.size s) at of
            Done => Ok (List.rev acc)
          | Got (b, pos, line) => loop ((pos, line), b :: acc)
          | Bad (bad, _, _) => Error bad
    in
      loop ((0, 1), [])
    end

  fun decodeLenientWith mode s =
    let
      fun loop (at, good, bad) =
        case next mode (s, String.size s) at of
            Done => (List.rev good, List.rev bad)
          | Got (b, pos, line) => loop ((pos, line), b :: good, bad)
          | Bad (e, pos, line) => loop ((pos, line), good, e :: bad)
    in
      loop ((0, 1), [], [])
    end

  fun fail ({error, ...} : located) = raise Pem (errorToString error)

  fun decodeWith mode s =
    case decodeResultWith mode s of
        Ok blocks => blocks
      | Error bad => fail bad

  fun decode s = decodeWith Lax s
  fun decodeResult s = decodeResultWith Lax s
  fun decodeLenient s = decodeLenientWith Lax s

  (* The rest is a slice of the same string: a loop over a document copies
     each block once and the document never. *)
  fun decodeNext ss =
    let
      val (s, start, len) = Substring.base ss
      val stop = start + len
    in
      case next Lax (s, stop) (start, 1) of
          Done => NONE
        | Got (b, pos, _) => SOME (b, Substring.substring (s, pos, stop - pos))
        | Bad (bad, _, _) => fail bad
    end

  fun decodeFirst s = Option.map #1 (decodeNext (Substring.full s))

  fun decodeBytes s =
    List.map
      (fn {label, der} => {label = label, der = Byte.stringToBytes der})
      (decode s)

  fun isCanonical s =
    (case decodeResult s of
         Ok [b] => encode b = s
       | _ => false)
    handle Pem _ => false

  fun find label (blocks : block list) =
    List.find (fn b => #label b = label) blocks
  fun filterLabel label (blocks : block list) =
    List.filter (fn b => #label b = label) blocks

  (* ---- Labels as data (RFC 7468 section 4, figure 4) -------------------- *)

  datatype kind =
      Certificate
    | X509Crl
    | CertificateRequest
    | Pkcs7
    | Cms
    | PrivateKey
    | EncryptedPrivateKey
    | AttributeCertificate
    | PublicKey
    | RsaPrivateKey
    | RsaPublicKey
    | EcPrivateKey
    | DsaPrivateKey
    | OpensshPrivateKey
    | Other of string

  fun labelOfKind k =
    case k of
        Certificate => "CERTIFICATE"
      | X509Crl => "X509 CRL"
      | CertificateRequest => "CERTIFICATE REQUEST"
      | Pkcs7 => "PKCS7"
      | Cms => "CMS"
      | PrivateKey => "PRIVATE KEY"
      | EncryptedPrivateKey => "ENCRYPTED PRIVATE KEY"
      | AttributeCertificate => "ATTRIBUTE CERTIFICATE"
      | PublicKey => "PUBLIC KEY"
      | RsaPrivateKey => "RSA PRIVATE KEY"
      | RsaPublicKey => "RSA PUBLIC KEY"
      | EcPrivateKey => "EC PRIVATE KEY"
      | DsaPrivateKey => "DSA PRIVATE KEY"
      | OpensshPrivateKey => "OPENSSH PRIVATE KEY"
      | Other label => label

  fun kindOfLabel label =
    case label of
        "CERTIFICATE" => Certificate
      | "X509 CRL" => X509Crl
      | "CERTIFICATE REQUEST" => CertificateRequest
      | "PKCS7" => Pkcs7
      | "CMS" => Cms
      | "PRIVATE KEY" => PrivateKey
      | "ENCRYPTED PRIVATE KEY" => EncryptedPrivateKey
      | "ATTRIBUTE CERTIFICATE" => AttributeCertificate
      | "PUBLIC KEY" => PublicKey
      | "RSA PRIVATE KEY" => RsaPrivateKey
      | "RSA PUBLIC KEY" => RsaPublicKey
      | "EC PRIVATE KEY" => EcPrivateKey
      | "DSA PRIVATE KEY" => DsaPrivateKey
      | "OPENSSH PRIVATE KEY" => OpensshPrivateKey
      | _ => Other label

  (* Historical labels: RFC 7468 sections 5.1, 6 and 7. *)
  fun kindOfLabelLegacy label =
    case label of
        "X509 CERTIFICATE" => Certificate
      | "X.509 CERTIFICATE" => Certificate
      | "CRL" => X509Crl
      | "NEW CERTIFICATE REQUEST" => CertificateRequest
      | _ => kindOfLabel label

  fun ofKind kind (blocks : block list) =
    List.map #der (List.filter (fn b => kindOfLabel (#label b) = kind) blocks)
end
