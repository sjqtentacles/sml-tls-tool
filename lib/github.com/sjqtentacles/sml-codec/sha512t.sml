(* sha512t.sml

   SHA-512/224 and SHA-512/256 (FIPS 180-4 sections 5.3.6 and 6.7): the
   SHA-512 compression function with their own initial values, output cut to
   28 and 32 bytes. They are not prefixes of a SHA-512 digest. *)

structure Sha512_224 :> HASH = Sha512Fn
  (val iv : Word64.word list =
     [ 0wx8c3d37c819544da2, 0wx73e1996689dcd4d6
     , 0wx1dfab7ae32ff9c82, 0wx679dd514582f9fcf
     , 0wx0f6d2b697bd44da8, 0wx77e36f7304c48942
     , 0wx3f9d85a86a1d36c8, 0wx1112e6ad91d692a1 ]
   val digestSize = 28)

structure Sha512_256 :> HASH = Sha512Fn
  (val iv : Word64.word list =
     [ 0wx22312194fc2bf72c, 0wx9f555fa3c84c64c2
     , 0wx2393b86b6f53b151, 0wx963877195940eabd
     , 0wx96283ee2a88effe3, 0wxbe5e1e2553863992
     , 0wx2b0199fc2c85b8aa, 0wx0eb72ddc81c52ca2 ]
   val digestSize = 32)
