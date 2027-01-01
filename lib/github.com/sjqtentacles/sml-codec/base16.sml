(* base16.sml *)

structure Base16 :> BASE16 =
struct
  fun nibble lower n =
    if n < 10 then Char.chr (Char.ord #"0" + n)
    else Char.chr ((if lower then Char.ord #"a" else Char.ord #"A") + (n - 10))

  fun encodeWith lower s =
    String.concat
      (List.map
        (fn c =>
          let val b = Char.ord c
          in String.implode [nibble lower (b div 16), nibble lower (b mod 16)] end)
        (String.explode s))

  fun encode s = encodeWith true s
  fun encodeUpper s = encodeWith false s

  fun hexVal c =
    if c >= #"0" andalso c <= #"9" then SOME (Char.ord c - Char.ord #"0")
    else if c >= #"a" andalso c <= #"f" then SOME (Char.ord c - Char.ord #"a" + 10)
    else if c >= #"A" andalso c <= #"F" then SOME (Char.ord c - Char.ord #"A" + 10)
    else NONE

  datatype error =
      BadChar of int * char
    | BadLength of int
    | BadPadding of int
    | NonCanonical
  datatype 'a result = Ok of 'a | Err of error

  fun errorMessage e =
    case e of
        BadChar (i, c) =>
          "invalid character #\"" ^ Char.toString c ^ "\" at offset "
          ^ Int.toString i
      | BadLength n => "invalid input length " ^ Int.toString n
      | BadPadding i => "misplaced padding at offset " ^ Int.toString i
      | NonCanonical => "non-zero unused bits in the last character"

  fun decodeResult s =
    let
      val n = String.size s
      (* offset of the first non-hex character, if any *)
      fun bad i =
        if i >= n then NONE
        else case hexVal (String.sub (s, i)) of
                 NONE => SOME i
               | SOME _ => bad (i + 1)
      fun nib i = valOf (hexVal (String.sub (s, i)))
    in
      case bad 0 of
          SOME i => Err (BadChar (i, String.sub (s, i)))
        | NONE =>
            if n mod 2 <> 0 then Err (BadLength n)
            else Ok (CharVector.tabulate (n div 2, fn j =>
                       Char.chr (nib (2 * j) * 16 + nib (2 * j + 1))))
    end

  fun decode s =
    case decodeResult s of Ok bytes => SOME bytes | Err _ => NONE

  fun encodeBytes v = encode (Byte.bytesToString v)
  fun decodeBytes s = Option.map Byte.stringToBytes (decode s)
end
