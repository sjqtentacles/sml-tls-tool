(* bigint.sig

   Arbitrary-precision signed integers in pure Standard ML.

   The representation is sign-magnitude over a base-2^32 limb vector
   (little-endian).  Multiplication uses Karatsuba above a small cutoff and
   schoolbook below it; division is Knuth's Algorithm D; GCD is the binary
   (Stein) algorithm, after one division when the operands differ in
   length; modular exponentiation is Montgomery for odd moduli and
   square-and-multiply with a division per step for even ones; and primality
   testing is Miller-Rabin over fixed witness bases, with a strong Lucas test
   added above the range where those bases are proven.

   The abstract type is named [int] so the structure reads like an integer
   module.  Where an argument or result is given as [Int.int] it is the host
   machine integer; every other [int] in this signature is the
   arbitrary-precision type.  Four of the original functions use the bignum
   where the host integer would be natural -- the radix of [toStringRadix],
   the result of [sign], the exponent of [pow] and the round count of
   [isProbablePrime] -- and are kept as they are; [toStringBase], [signum],
   [powInt] and [isPrime] are the host-integer spellings.  String output
   follows the Basis convention of a leading "~" for negatives, so [toString]
   agrees character-for-character with [IntInf.toString].

   The representation is canonical (no high zero limbs, one zero), so [int]
   is an equality type and [=] is numeric equality.

   Cost, for operands of n limbs (m for the smaller one): [add], [sub],
   [compare], the bit operations and the byte codecs are O(n); [mul] is
   O(n * m) below 32 limbs and O(n^1.585) above; [divMod] and [quotRem] are
   O(m * (n - m)); [toString], [fromString] and their radix forms are
   O(n^2), except in radices 2, 4, 8, 16 and 32 (and so [fmt] and [scan]
   in BIN, OCT and HEX), where digits are read from and written to the
   limbs directly, O(n); [gcd] (and [lcm], which calls it) is one division
   of the longer operand by the shorter, O(m * (n - m)), then one O(m) pass
   per bit of the shorter, O(m^2) with a large constant; [extGcd] and
   [modInverse] are Euclid's algorithm with a division per step, O(n^2)
   overall; [modpow] is one multiply and reduction per exponent bit, O(n^2)
   each; [toLarge] and [fromLarge] halve the limbs recursively and join
   the halves with [IntInf] shifts, O(n log n) where those shifts are
   linear.

   The library is written against the Basis fixed-width words only.
   [IntInf] appears in exactly two places, [toLarge] and [fromLarge], which
   exist to convert to and from it; no other function uses it.

   Not constant-time: the running time of every operation, [modpow] and
   [modInverse] included, depends on the values of the operands (limb counts
   are normalised, zero windows skip a multiply, the final Montgomery
   subtraction is conditional).  Do not use it where a secret exponent or
   key must be protected from timing observation. *)

signature BIGINT =
sig
  eqtype int

  (* ---- Conversions ---- *)

  (* Inject a host integer (handles the most-negative value). *)
  val fromInt   : Int.int -> int
  (* Project to a host integer; NONE when out of [Int] range. *)
  val toInt     : int -> Int.int option
  (* Parse a base-10 numeral with an optional leading "~", "-" or "+".
     NONE on empty input or any non-digit. *)
  val fromString : string -> int option
  (* Base-10 numeral, "~"-prefixed when negative. *)
  val toString  : int -> string
  (* [toStringRadix r n] renders n in radix r (2 <= r <= 36) using digits
     0-9a-z, "~"-prefixed when negative.  The radix is itself an [int]. *)
  val toStringRadix : int -> int -> string

  (* ---- Arithmetic ---- *)

  val ~   : int -> int
  val +   : int * int -> int
  val -   : int * int -> int
  val *   : int * int -> int
  (* Prefix spellings of the operators above, for ergonomic qualified use. *)
  val add : int * int -> int
  val sub : int * int -> int
  val mul : int * int -> int

  (* Floored division: the remainder takes the sign of the divisor.
     Agrees with [IntInf.divMod].  Raises [Div] when the divisor is zero. *)
  val divMod  : int * int -> int * int
  (* Truncated division: the remainder takes the sign of the dividend.
     Agrees with [IntInf.quotRem].  Raises [Div] when the divisor is zero. *)
  val quotRem : int * int -> int * int

  val compare : int * int -> order
  (* The sign as a bignum: ~1, 0 or 1. *)
  val sign : int -> int
  val abs  : int -> int

  (* [pow (b, e)] is b raised to e; raises [Domain] for negative e. *)
  val pow  : int * int -> int
  (* Greatest common divisor, always non-negative. *)
  val gcd  : int * int -> int
  (* [modpow (b, e, m)] is (b^e) mod m for e >= 0 and m > 0; the result is the
     non-negative residue.  Raises [Domain] for negative e, [Div] for m <= 0. *)
  val modpow : int * int * int -> int
  (* Fixed-base Miller-Rabin.  The second argument is the number of small prime
     witness bases (2, 3, ..., 37) to try, clamped to 1..12.  With all 12 the
     answer is proven correct for n < 318665857834031151167461; from there on a
     strong Lucas test is run as well (the Baillie-PSW combination), for which
     no composite that passes is known.  With fewer than 12, [false] is still
     certain but some composites are reported as prime.  A count
     below 1 runs one base (2); a count outside the host [Int] range, of
     either sign, runs all 12. *)
  val isProbablePrime : int * int -> bool

  (* ---- Integer roots ---- *)

  (* [isqrt n] is the floor of the square root of n; raises [Domain] for n < 0.
     Satisfies isqrt n * isqrt n <= n < (isqrt n + 1) * (isqrt n + 1). *)
  val isqrt : int -> int
  (* An alias for [isqrt]. *)
  val sqrt  : int -> int
  (* [nthRoot (k, n)] is the floor of the k-th root of n, for k >= 1 and n >= 0.
     Raises [Domain] when k < 1 or n < 0. *)
  val nthRoot : Int.int * int -> int

  (* ---- Bitwise operations ----

     [andb], [orb], [xorb] and [notb] treat each operand as an infinite
     two's-complement bit string (negatives have infinite leading ones), so the
     results agree with [IntInf.andb]/[orb]/[xorb]/[notb] for every sign.  The
     shifts are arithmetic: [shl (n, k)] multiplies by 2^k and [shr (n, k)] is a
     floored divide by 2^k, agreeing with [IntInf.<<] and [IntInf.~>>].  Bit
     indices are 0-based from the least-significant bit; negative shift or bit
     indices raise [Domain]. *)
  val andb : int * int -> int
  val orb  : int * int -> int
  val xorb : int * int -> int
  val notb : int -> int
  val shl  : int * Int.int -> int
  val shr  : int * Int.int -> int
  (* [bit (n, i)] / [testBit (n, i)] is the i-th two's-complement bit of n. *)
  val bit     : int * Int.int -> bool
  val testBit : int * Int.int -> bool
  (* [n] with two's-complement bit i set / cleared. *)
  val setBit   : int * Int.int -> int
  val clearBit : int * Int.int -> int
  (* The number of set bits in the magnitude |n|. *)
  val popcount  : int -> Int.int
  (* The number of bits in the magnitude |n|; [bitLength] of 0 is 0. *)
  val bitLength : int -> Int.int

  (* ---- Byte serialization (big-endian, unsigned magnitude) ----

     [toBytes n] is the minimal big-endian byte string of the magnitude |n|
     (no leading zero bytes; 0 encodes as the empty vector); the sign is
     dropped.  [fromBytes] reads a big-endian unsigned magnitude and always
     yields a value >= 0.  Hence [fromBytes (toBytes n) = n] for all n >= 0,
     e.g. 256 <-> [0wx01, 0wx00] and 0 <-> []. *)
  val toBytes   : int -> Word8Vector.vector
  val fromBytes : Word8Vector.vector -> int

  (* ==== Additions ====

     Note for code that writes [open BigInt]: the names below include [<],
     [<=], [>], [>=], [div], [mod], [min], [max], [quot] and [rem], so after
     the [open] those mean the bignum operations, exactly as [+], [-], [*],
     [~], [abs] and [compare] always did, and a host-integer use such as
     [n < 2] or [i mod 4] with [n, i : Int.int] no longer type-checks there.
     Write [Int.< (n, 2)] and [Int.mod (i, 4)], or use the structure
     qualified ([structure B = BigInt]), which is unaffected. *)

  (* ---- Basis INTEGER-style conveniences ---- *)

  val zero : int
  val one  : int
  val isZero : int -> bool
  val isEven : int -> bool
  val isOdd  : int -> bool
  val <  : int * int -> bool
  val <= : int * int -> bool
  val >  : int * int -> bool
  val >= : int * int -> bool
  val min : int * int -> int
  val max : int * int -> int
  (* The halves of [divMod] (floored) and [quotRem] (truncated); [Div] for a
     zero divisor. *)
  val div  : int * int -> int
  val mod  : int * int -> int
  val quot : int * int -> int
  val rem  : int * int -> int
  (* Both negative, both zero or both positive, as [IntInf.sameSign]. *)
  val sameSign : int * int -> bool

  (* ---- Host-integer spellings ----

     [sign], [pow] and [toStringRadix] above take or return a bignum where the
     natural type is the host integer; these do the same work with [Int.int],
     like [IntInf.sign] and [IntInf.pow]. *)

  (* ~1, 0 or 1. *)
  val signum : int -> Int.int
  (* [powInt (b, e)] is b raised to e; [Domain] for negative e. *)
  val powInt : int * Int.int -> int
  (* [toStringBase r n] is [toStringRadix (fromInt r) n]; [Domain] unless
     2 <= r <= 36. *)
  val toStringBase : Int.int -> int -> string
  (* [log2 n] is the floor of the base-2 logarithm, bitLength n - 1;
     [Domain] for n <= 0. *)
  val log2 : int -> Int.int

  (* ---- Text and IntInf interop ---- *)

  (* The inverse of [toStringBase]: an optional "~", "-" or "+" and then
     digits of radix r, letters in either case.  NONE on empty input or a
     character that is not a digit of that radix; [Domain] unless
     2 <= r <= 36. *)
  val fromStringRadix : Int.int -> string -> int option
  (* As [IntInf.fmt]: "~" for negatives, upper-case letters for HEX. *)
  val fmt : StringCvt.radix -> int -> string
  (* As [IntInf.scan]: skips leading whitespace, takes an optional sign
     ("~", "-" or "+"), for HEX an optional "0x" or "0X" that is followed by
     a hex digit, then the longest run of digits (either letter case).  NONE
     when no digit is found. *)
  val scan : StringCvt.radix -> (char, 'a) StringCvt.reader
             -> (int, 'a) StringCvt.reader
  (* Exact conversion to and from the Basis [IntInf.int], for every value
     of either sign.  These two are the library's only use of [IntInf]. *)
  val toLarge   : int -> IntInf.int
  val fromLarge : IntInf.int -> int

  (* ---- Number-theory primitives ---- *)

  (* [extGcd (a, b)] is (g, x, y) with a*x + b*y = g = gcd (a, b), g >= 0. *)
  val extGcd : int * int -> int * int * int
  (* [modInverse (a, m)] is SOME x with a*x mod m = 1 and 0 <= x < m, or NONE
     when a and m share a factor.  Any a is accepted; m = 1 gives SOME 0.
     Raises [Div] for m <= 0. *)
  val modInverse : int * int -> int option
  (* Least common multiple, always non-negative; 0 when either argument is. *)
  val lcm : int * int -> int
  (* Whether n is the square of an integer; false for n < 0. *)
  val isSquare : int -> bool
  (* [jacobi (a, n)] is the Jacobi symbol (a/n), one of ~1, 0, 1, for any a
     and odd n > 0; [Domain] otherwise. *)
  val jacobi : int * int -> Int.int
  (* [isProbablePrime (n, fromInt 12)]: proven below
     318665857834031151167461, Baillie-PSW from there on. *)
  val isPrime : int -> bool
  (* The least n' > n with [isPrime n']; 2 for every n < 2. *)
  val nextPrime : int -> int

  (* ---- More byte codecs ----

     [toBytesPadded (n, len)] is the magnitude |n| as exactly len big-endian
     bytes, zero-filled on the left (I2OSP of RFC 8017, section 4.1); it
     raises [Size] when len < 0 or |n| needs more than len bytes.
     [toBytesLE]/[fromBytesLE] are [toBytes]/[fromBytes] in little-endian
     byte order.  [toBytesSigned] is the minimal big-endian two's complement
     of n, the content octets of a DER INTEGER (X.690, section 8.3): 0 is
     [0wx00], 128 is [0wx00, 0wx80], ~128 is [0wx80].  [fromBytesSigned]
     reads any big-endian two's complement string, minimal or not, and the
     empty string as 0, so [fromBytesSigned (toBytesSigned n) = n] for
     every n. *)
  val toBytesPadded   : int * Int.int -> Word8Vector.vector
  val toBytesLE       : int -> Word8Vector.vector
  val fromBytesLE     : Word8Vector.vector -> int
  val toBytesSigned   : int -> Word8Vector.vector
  val fromBytesSigned : Word8Vector.vector -> int
end
