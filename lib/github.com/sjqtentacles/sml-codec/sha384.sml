(* sha384.sml

   SHA-384 (RFC 6234 / FIPS 180-4): the SHA-512 compression function with
   its own initial values, output cut to 48 bytes. *)

structure Sha384 :> HASH = Sha512Fn
  (val iv : Word64.word list =
     [ 0wxcbbb9d5dc1059ed8, 0wx629a292a367cd507
     , 0wx9159015a3070dd17, 0wx152fecd8f70e5939
     , 0wx67332667ffc00b31, 0wx8eb44a8768581511
     , 0wxdb0c2e0d64f98fa7, 0wx47b5481dbefa4fa4 ]
   val digestSize = 48)
