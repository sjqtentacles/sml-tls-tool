structure RecordFramer :> RECORD_FRAMER =
struct
  exception Framer of string

  (* The bytes received after the last complete record. *)
  type t = string
  val empty = ""

  val headerLen = 5
  val maxBody = 16640

  fun feed (pending, bytes) =
    let
      val s = pending ^ bytes
      val size = String.size s
      fun byteAt i = Char.ord (String.sub (s, i))
      fun loop (pos, acc) =
        if size - pos < headerLen then (List.rev acc, String.extract (s, pos, NONE))
        else
          let val body = byteAt (pos + 3) * 256 + byteAt (pos + 4)
              val whole = headerLen + body
          in
            if body > maxBody then raise Framer "record too long"
            else if size - pos < whole then
              (List.rev acc, String.extract (s, pos, NONE))
            else loop (pos + whole, String.substring (s, pos, whole) :: acc)
          end
    in loop (0, []) end
end
