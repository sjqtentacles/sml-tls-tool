(* pbkdf2.sml

   PBKDF2 (RFC 2898 / RFC 8018). For each output block i,
     T_i = U_1 xor U_2 xor ... xor U_c   where
     U_1 = PRF(password, salt || INT_32_BE(i)) and U_j = PRF(password, U_{j-1}).
   The derived key is T_1 || T_2 || ... truncated to dkLen bytes. *)

structure Pbkdf2 :> PBKDF2 =
struct
  exception InvalidParams of string

  fun int32be (i : int) : string =
    String.implode (List.tabulate (4, fn k =>
      Char.chr (Word.toInt (Word.andb
        (Word.>> (Word.fromInt i, Word.fromInt (24 - k*8)), 0wxff)))))

  (* acc[k] := acc[k] xor u[k] for the hLen bytes of u. *)
  fun xorInto (acc : Word8Array.array, u : string) : unit =
    let
      val n = Word8Array.length acc
      fun go k =
        if k >= n then ()
        else
          ( Word8Array.update (acc, k,
              Word8.xorb (Word8Array.sub (acc, k),
                          Word8.fromInt (Char.ord (String.sub (u, k)))))
          ; go (k + 1) )
    in
      go 0
    end

  (* keyed turns the password into the PRF (HMAC with that key), preparing
     the key once for all the iterations; hLen is the PRF output size. *)
  fun derive (keyed : string -> string -> string) (hLen : int)
             {password:string, salt:string, iters:int, dkLen:int} : string =
    let
      val () = if iters < 1 then raise InvalidParams "iters must be at least 1"
               else if dkLen < 0 then raise InvalidParams "dkLen must not be negative"
               else ()
      val nBlocks = (dkLen + hLen - 1) div hLen
      val prf = keyed password

      fun block (i : int) : string =
        let
          val u1 = prf (salt ^ int32be i)
          val acc = Word8Array.tabulate (hLen, fn k =>
                      Word8.fromInt (Char.ord (String.sub (u1, k))))
          fun loop (j : int, prev : string) : unit =
            if j > iters then ()
            else
              let val cur = prf prev
              in xorInto (acc, cur); loop (j + 1, cur) end
          val () = loop (2, u1)
        in
          Byte.bytesToString (Word8Array.vector acc)
        end

      val full = String.concat (List.tabulate (nBlocks, fn i => block (i + 1)))
    in
      String.substring (full, 0, dkLen)
    end

  fun pbkdf2Sha256 args = derive Hmac.keyedSha256 32 args
  fun pbkdf2Sha512 args = derive Hmac.keyedSha512 64 args
end
