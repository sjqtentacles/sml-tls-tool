(* sha224.sml

   SHA-224 (RFC 6234 / FIPS 180-4): the SHA-256 compression function with
   its own initial values, output cut to 28 bytes. *)

structure Sha224 :> HASH = Sha256Fn
  (val iv : Word32.word * Word32.word * Word32.word * Word32.word
            * Word32.word * Word32.word * Word32.word * Word32.word =
     (0wxc1059ed8,0wx367cd507,0wx3070dd17,0wxf70e5939,
      0wxffc00b31,0wx68581511,0wx64f98fa7,0wxbefa4fa4)
   val digestSize = 28)
