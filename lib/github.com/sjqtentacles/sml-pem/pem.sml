(* pem.sml

   PEM (RFC 7468) encode/decode over Base64 (from the vendored sml-codec). *)

structure Pem :> PEM =
struct
  exception Pem of string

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
  fun checkLabel label =
    if List.all (fn c => c >= #" " andalso c <= #"~") (String.explode label)
    then ()
    else raise Pem "label contains a non-printable or non-ASCII character"

  fun encode {label, der} =
    let
      val () = checkLabel label
      val body = chunk64 (Base64.encode der)
      val lines =
        (beginPre ^ label ^ suffix) :: body @ [endPre ^ label ^ suffix]
    in
      String.concat (List.map (fn l => l ^ newline) lines)
    end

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

  (* Lines may end in CRLF, CR or LF. Splitting at every CR and LF turns a CRLF
     into an extra empty line, which is ignored both inside and outside a
     block. Trailing spaces and tabs are not significant. *)
  fun splitLines s =
    List.map
      (Substring.string
         o Substring.dropr (fn c => c = #" " orelse c = #"\t")
         o Substring.full)
      (String.fields (fn c => c = #"\n" orelse c = #"\r") s)

  fun isBase64Char c =
    Char.isAlphaNum c orelse c = #"+" orelse c = #"/"

  (* Decode a block body: whitespace is skipped, then only the standard
     alphabet followed by at most two `=` is allowed. (Base64.decode alone
     would also take the URL alphabet and drop `=` anywhere.) *)
  fun decodeBody body =
    let
      fun isBlank c =
        c = #" " orelse c = #"\t" orelse c = #"\v" orelse c = #"\f"
      val text = String.concat (String.tokens isBlank body)
      val pad = Substring.string
                  (Substring.dropl isBase64Char (Substring.full text))
    in
      if pad = "" orelse pad = "=" orelse pad = "=="
      then Base64.decode text
      else NONE
    end

  fun decode input =
    let
      val lines = splitLines input

      fun finishBlock label body =
        case decodeBody (String.concat (List.rev body)) of
            SOME der => {label = label, der = der}
          | NONE => raise Pem ("invalid Base64 body in block " ^ label)

      (* Inside a block: accumulate body lines until the matching END. *)
      fun collect label body [] =
            raise Pem ("BEGIN " ^ label ^ " without matching END")
        | collect label body (l :: rest) =
            (case endLabel l of
                 SOME other =>
                   if other = label
                   then finishBlock label body :: scan rest
                   else raise Pem ("END label mismatch: BEGIN " ^ label ^
                                   " vs END " ^ other)
               | NONE =>
                   (case beginLabel l of
                        SOME _ => raise Pem ("nested BEGIN inside block " ^ label)
                      | NONE => collect label (l :: body) rest))

      (* Outside any block: skip explanatory text until the next BEGIN. *)
      and scan [] = []
        | scan (l :: rest) =
            (case beginLabel l of
                 SOME label => collect label [] rest
               | NONE => scan rest)
    in
      scan lines
    end
end
