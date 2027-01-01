(* base64.sml *)

structure Base64 :> BASE64 =
struct
  val stdAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  val urlAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

  fun encodeWith alpha pad s =
    let
      val a = Vector.fromList (String.explode alpha)
      fun ch i = Vector.sub (a, i)
      val bytes = String.explode s
      fun go cs acc =
        case cs of
            [] => List.rev acc
          | [c0] =>
              let
                val b0 = Char.ord c0
                val e0 = ch (b0 div 4)
                val e1 = ch ((b0 mod 4) * 16)
              in
                List.rev (if pad then #"=" :: #"=" :: e1 :: e0 :: acc
                          else e1 :: e0 :: acc)
              end
          | [c0, c1] =>
              let
                val b0 = Char.ord c0 and b1 = Char.ord c1
                val e0 = ch (b0 div 4)
                val e1 = ch ((b0 mod 4) * 16 + b1 div 16)
                val e2 = ch ((b1 mod 16) * 4)
              in
                List.rev (if pad then #"=" :: e2 :: e1 :: e0 :: acc
                          else e2 :: e1 :: e0 :: acc)
              end
          | c0 :: c1 :: c2 :: rest =>
              let
                val b0 = Char.ord c0 and b1 = Char.ord c1 and b2 = Char.ord c2
                val e0 = ch (b0 div 4)
                val e1 = ch ((b0 mod 4) * 16 + b1 div 16)
                val e2 = ch ((b1 mod 16) * 4 + b2 div 64)
                val e3 = ch (b2 mod 64)
              in
                go rest (e3 :: e2 :: e1 :: e0 :: acc)
              end
    in
      String.implode (go bytes [])
    end

  fun encode s = encodeWith stdAlpha true s
  fun encodeUrl s = encodeWith urlAlpha false s

  fun encodeUrlPadded s = encodeWith urlAlpha true s

  fun encodeMime s =
    let
      val e = encode s
      val n = String.size e
      fun lines i acc =
        if i >= n then String.concat (List.rev acc)
        else
          let val k = Int.min (76, n - i)
          in lines (i + k) ("\r\n" :: String.substring (e, i, k) :: acc) end
    in
      lines 0 []
    end

  fun encodedLength {padded} n =
    if n < 0 then raise Domain
    else if padded then 4 * (n div 3 + (if n mod 3 = 0 then 0 else 1))
    else 4 * (n div 3) + (case n mod 3 of 0 => 0 | 1 => 2 | _ => 3)

  datatype error = datatype Base16.error
  datatype result = datatype Base16.result
  val errorMessage = Base16.errorMessage

  (* The value of a character in the standard alphabet, the URL-safe one, or
     both; ~1 when it is in neither. *)
  fun common c =
    if c >= #"A" andalso c <= #"Z" then Char.ord c - Char.ord #"A"
    else if c >= #"a" andalso c <= #"z" then Char.ord c - Char.ord #"a" + 26
    else if c >= #"0" andalso c <= #"9" then Char.ord c - Char.ord #"0" + 52
    else ~1
  fun stdVal c = if c = #"+" then 62 else if c = #"/" then 63 else common c
  fun urlVal c = if c = #"-" then 62 else if c = #"_" then 63 else common c
  fun anyVal c =
    if c = #"+" orelse c = #"-" then 62
    else if c = #"/" orelse c = #"_" then 63
    else common c

  datatype padding = Optional | Required | Forbidden

  (* Bytes encoded by a body of e characters (the input without its trailing
     '=' run); e mod 4 = 1 is ruled out by the callers. *)
  fun bodyBytes e = (e div 4) * 3 + (case e mod 4 of 2 => 1 | 3 => 2 | _ => 0)

  (* Offset just past the last character that is not '='. *)
  fun bodyEnd s =
    let fun back i = if i > 0 andalso String.sub (s, i - 1) = #"=" then back (i - 1) else i
    in back (String.size s) end

  (* The structural checks of each padding rule on an input of n characters
     whose body is e characters long. *)
  fun shapeError padding (n, e) =
    let val npad = n - e
    in
      case padding of
          Optional =>
            if npad > 0 andalso (npad > 2 orelse n mod 4 <> 0)
            then SOME (BadPadding e)
            else if e mod 4 = 1 then SOME (BadLength n)
            else NONE
        | Required =>
            if npad > 2 then SOME (BadPadding e)
            else if n mod 4 <> 0 then SOME (BadLength n)
            else NONE
        | Forbidden =>
            if npad > 0 then SOME (BadPadding e)
            else if e mod 4 = 1 then SOME (BadLength n)
            else NONE
    end

  fun decodeWith (value : char -> int, padding, strict) s =
    let
      val n = String.size s
      val e = bodyEnd s
      fun v i = value (String.sub (s, i))
      (* offset of the first body character outside the alphabet, if any *)
      fun bad i = if i >= e then NONE else if v i < 0 then SOME i else bad (i + 1)
      (* the bits of the last character that encode nothing *)
      fun spare () =
        case e mod 4 of
            2 => v (e - 1) mod 16
          | 3 => v (e - 1) mod 4
          | _ => 0
      fun byte j =
        let
          val g = 4 * (j div 3)
        in
          Char.chr
            (case j mod 3 of
                 0 => v g * 4 + v (g + 1) div 16
               | 1 => (v (g + 1) mod 16) * 16 + v (g + 2) div 4
               | _ => (v (g + 2) mod 4) * 64 + v (g + 3))
        end
    in
      case bad 0 of
          SOME i =>
            let val c = String.sub (s, i)
            in Err (if c = #"=" then BadPadding i else BadChar (i, c)) end
        | NONE =>
            (case shapeError padding (n, e) of
                 SOME err => Err err
               | NONE =>
                   if strict andalso spare () <> 0 then Err NonCanonical
                   else Ok (CharVector.tabulate (bodyBytes e, byte)))
    end

  fun decodeResult s = decodeWith (anyVal, Optional, false) s
  fun decodeStrictResult s = decodeWith (stdVal, Required, true) s
  fun decodeUrlResult s = decodeWith (urlVal, Forbidden, true) s

  fun toOption r = case r of Ok bytes => SOME bytes | Err _ => NONE

  fun decode s = toOption (decodeResult s)
  fun decodeStrict s = toOption (decodeStrictResult s)
  fun decodeUrl s = toOption (decodeUrlResult s)

  fun decodeMime s =
    decodeStrict
      (String.translate
         (fn c => if c = #"\r" orelse c = #"\n" orelse c = #" " orelse c = #"\t"
                  then "" else String.str c)
         s)

  fun decodedLength s =
    let
      val n = String.size s
      val e = bodyEnd s
      (* a '=' before the trailing run is misplaced padding *)
      fun inner i = i < e andalso (String.sub (s, i) = #"=" orelse inner (i + 1))
    in
      if inner 0 then NONE
      else
        case shapeError Optional (n, e) of
            SOME _ => NONE
          | NONE => SOME (bodyBytes e)
    end

  fun encodeBytes v = encode (Byte.bytesToString v)
  fun decodeBytes s = Option.map Byte.stringToBytes (decode s)
end
