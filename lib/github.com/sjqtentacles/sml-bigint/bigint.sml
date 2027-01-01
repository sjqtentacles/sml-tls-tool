(* bigint.sml

   Sign-magnitude arbitrary-precision integers over base-2^32 limbs.

   A magnitude is a [Word32.word vector] in little-endian order (index 0 is
   least significant) carrying no high-order zero limbs; the empty vector is
   the magnitude of zero.  A number is that magnitude paired with a sign in
   {~1, 0, 1}; the sign is 0 exactly when the magnitude is empty.

   Limb products are accumulated in [Word64], which is wide enough that
   a*b + c + d never overflows for 32-bit a,b,c,d (the maximum is exactly
   2^64-1).  All multi-limb work is done before the abstract type [int] is
   introduced, so plain integer literals keep their ordinary [Int.int]
   meaning throughout the helpers. *)

structure BigInt :> BIGINT =
struct

  (* ===== limb-level helpers (operating on Word32.word vectors) ===== *)

  type limb = Word32.word
  type mag  = limb vector

  fun to64 (w : limb) : Word64.word = Word64.fromLarge (Word32.toLarge w)
  fun to32 (w : Word64.word) : limb = Word32.fromLarge (Word64.toLarge w)

  val base64 : Word64.word = 0wx100000000   (* 2^32 *)

  val empty : mag = Vector.fromList []

  fun magIsZero (m : mag) = Vector.length m = 0

  (* Drop trailing (high-order) zero limbs from an array, yielding a vector. *)
  fun normArr (a : limb array) : mag =
    let
      fun top i = if i < 0 then ~1
                  else if Array.sub (a, i) <> 0w0 then i
                  else top (i - 1)
      val hi = top (Array.length a - 1)
    in
      if hi < 0 then empty
      else Vector.tabulate (hi + 1, fn i => Array.sub (a, i))
    end

  fun normVec (v : mag) : mag =
    let
      fun top i = if i < 0 then ~1
                  else if Vector.sub (v, i) <> 0w0 then i
                  else top (i - 1)
      val hi = top (Vector.length v - 1)
    in
      if hi < 0 then empty
      else if hi + 1 = Vector.length v then v
      else Vector.tabulate (hi + 1, fn i => Vector.sub (v, i))
    end

  fun magCompare (a : mag, b : mag) : order =
    let
      val la = Vector.length a
      val lb = Vector.length b
    in
      if la <> lb then Int.compare (la, lb)
      else
        let
          fun loop i =
            if i < 0 then EQUAL
            else
              let val x = Vector.sub (a, i) and y = Vector.sub (b, i)
              in if x = y then loop (i - 1)
                 else if Word32.< (x, y) then LESS else GREATER
              end
        in loop (la - 1) end
    end

  fun magAdd (a : mag, b : mag) : mag =
    let
      val la = Vector.length a and lb = Vector.length b
      val n = Int.max (la, lb)
      fun la' i = if i < la then Vector.sub (a, i) else 0w0
      fun lb' i = if i < lb then Vector.sub (b, i) else 0w0
      val res = Array.array (n + 1, 0w0 : limb)
      fun loop (i, carry) =
        if i >= n then Array.update (res, n, to32 carry)
        else
          let val sum = Word64.+ (Word64.+ (to64 (la' i), to64 (lb' i)), carry)
          in
            Array.update (res, i, to32 sum);
            loop (i + 1, Word64.>> (sum, 0w32))
          end
    in
      loop (0, 0w0); normArr res
    end

  (* Precondition: a >= b (as magnitudes). *)
  fun magSub (a : mag, b : mag) : mag =
    let
      val la = Vector.length a and lb = Vector.length b
      fun lb' i = if i < lb then Vector.sub (b, i) else 0w0
      val res = Array.array (la, 0w0 : limb)
      fun loop (i, borrow) =
        if i >= la then ()
        else
          let
            val ai = to64 (Vector.sub (a, i))
            val bi = Word64.+ (to64 (lb' i), borrow)
          in
            if Word64.>= (ai, bi)
            then (Array.update (res, i, to32 (Word64.- (ai, bi))); loop (i + 1, 0w0))
            else (Array.update (res, i, to32 (Word64.- (Word64.+ (ai, base64), bi)));
                  loop (i + 1, 0w1))
          end
    in
      loop (0, 0w0); normArr res
    end

  fun magMulSchool (a : mag, b : mag) : mag =
    let
      val la = Vector.length a and lb = Vector.length b
    in
      if la = 0 orelse lb = 0 then empty
      else
        let
          val res = Array.array (la + lb, 0w0 : limb)
          fun outer i =
            if i >= la then ()
            else
              let
                val ai = to64 (Vector.sub (a, i))
                fun inner (j, carry) =
                  if j >= lb
                  then Array.update (res, i + lb, to32 carry)
                  else
                    let
                      val cur = to64 (Array.sub (res, i + j))
                      val prod = Word64.+ (Word64.+ (Word64.* (ai, to64 (Vector.sub (b, j))), cur), carry)
                    in
                      Array.update (res, i + j, to32 prod);
                      inner (j + 1, Word64.>> (prod, 0w32))
                    end
              in
                inner (0, 0w0); outer (i + 1)
              end
        in
          outer 0; normArr res
        end
    end

  (* Shift a magnitude left by [k] whole limbs (multiply by base^k). *)
  fun shiftLimbs (v : mag, k) : mag =
    if Vector.length v = 0 then empty
    else Vector.tabulate (Vector.length v + k,
            fn i => if i < k then 0w0 else Vector.sub (v, i - k))

  (* Low [m] limbs / the rest, as a (low, high) split. *)
  fun splitAt (v : mag, m) : mag * mag =
    let val n = Vector.length v
    in
      if m >= n then (v, empty)
      else (normVec (Vector.tabulate (m, fn i => Vector.sub (v, i))),
            normVec (Vector.tabulate (n - m, fn i => Vector.sub (v, i + m))))
    end

  val karatsubaCutoff = 32

  fun magMul (a : mag, b : mag) : mag =
    let
      val la = Vector.length a and lb = Vector.length b
    in
      if la = 0 orelse lb = 0 then empty
      else if la < karatsubaCutoff orelse lb < karatsubaCutoff
      then magMulSchool (a, b)
      else
        let
          val m = Int.div (Int.max (la, lb) + 1, 2)
          val (a0, a1) = splitAt (a, m)
          val (b0, b1) = splitAt (b, m)
          val z0 = magMul (a0, b0)
          val z2 = magMul (a1, b1)
          val z1 = magSub (magSub (magMul (magAdd (a0, a1), magAdd (b0, b1)), z2), z0)
        in
          magAdd (magAdd (shiftLimbs (z2, 2 * m), shiftLimbs (z1, m)), z0)
        end
    end

  (* ----- bit-level helpers for division, gcd and shifting ----- *)

  fun limbBitLength (w : limb) : int =
    let fun loop (w, n) = if w = 0w0 then n else loop (Word32.>> (w, 0w1), n + 1)
    in loop (w, 0) end

  fun bitLength (v : mag) : int =
    let val n = Vector.length v
    in if n = 0 then 0 else (n - 1) * 32 + limbBitLength (Vector.sub (v, n - 1)) end

  fun testBit (v : mag, i) : bool =
    let val li = Int.div (i, 32) and bi = Int.mod (i, 32)
    in
      li < Vector.length v
      andalso Word32.andb (Word32.>> (Vector.sub (v, li), Word.fromInt bi), 0w1) = 0w1
    end

  fun shrBits (v : mag, k) : mag =
    let
      val limbShift = Int.div (k, 32) and bitShift = Int.mod (k, 32)
      val n = Vector.length v
    in
      if limbShift >= n then empty
      else
        let
          val m = n - limbShift
          fun limb i = Vector.sub (v, i + limbShift)
        in
          if bitShift = 0 then normVec (Vector.tabulate (m, limb))
          else
            normVec (Vector.tabulate (m, fn i =>
              let
                val lo = Word32.>> (limb i, Word.fromInt bitShift)
                val hi = if i + 1 < m
                         then Word32.<< (limb (i + 1), Word.fromInt (32 - bitShift))
                         else 0w0
              in Word32.orb (lo, hi) end))
        end
    end

  fun shlBits (v : mag, k) : mag =
    if Vector.length v = 0 then empty
    else
      let
        val limbShift = Int.div (k, 32) and bitShift = Int.mod (k, 32)
        val n = Vector.length v
      in
        if bitShift = 0
        then normVec (Vector.tabulate (n + limbShift,
               fn i => if i < limbShift then 0w0 else Vector.sub (v, i - limbShift)))
        else
          normVec (Vector.tabulate (n + limbShift + 1, fn i =>
            if i < limbShift then 0w0
            else
              let
                val j = i - limbShift
                val lo = if j < n then Word32.<< (Vector.sub (v, j), Word.fromInt bitShift) else 0w0
                val hi = if j >= 1 andalso j - 1 < n
                         then Word32.>> (Vector.sub (v, j - 1), Word.fromInt (32 - bitShift))
                         else 0w0
              in Word32.orb (lo, hi) end))
      end

  fun trailingZeros (v : mag) : int =
    let
      val n = Vector.length v
      fun firstNonZero i = if i >= n then ~1
                           else if Vector.sub (v, i) <> 0w0 then i
                           else firstNonZero (i + 1)
      val fi = firstNonZero 0
    in
      if fi < 0 then 0
      else
        let
          val w = Vector.sub (v, fi)
          fun ctz (w, n) = if Word32.andb (w, 0w1) = 0w1 then n
                           else ctz (Word32.>> (w, 0w1), n + 1)
        in fi * 32 + ctz (w, 0) end
    end

  (* ----- division ----- *)

  val mask32 : Word64.word = 0wxFFFFFFFF
  val oneMag : mag = Vector.fromList [0w1]

  (* Divide by one non-zero limb: (quotient, remainder).  One Word64 divide
     per dividend limb. *)
  fun magDivModSmall (a : mag, d : limb) : mag * limb =
    let
      val n = Vector.length a
      val d64 = to64 d
      val q = Array.array (n, 0w0 : limb)
      fun loop (i, r) =
        if i < 0 then r
        else
          let
            val cur = Word64.orb (Word64.<< (r, 0w32), to64 (Vector.sub (a, i)))
            val qd = Word64.div (cur, d64)
          in
            Array.update (q, i, to32 qd);
            loop (i - 1, Word64.- (cur, Word64.* (qd, d64)))
          end
      val r = loop (n - 1, 0w0)
    in
      (normArr q, to32 r)
    end

  (* [m * f + c] for one-limb f and c. *)
  fun magMulAddSmall (m : mag, f : limb, c : limb) : mag =
    let
      val n = Vector.length m
      val f64 = to64 f
      val res = Array.array (n + 1, 0w0 : limb)
      fun loop (i, carry) =
        if i >= n then Array.update (res, n, to32 carry)
        else
          let val p = Word64.+ (Word64.* (to64 (Vector.sub (m, i)), f64), carry)
          in Array.update (res, i, to32 p); loop (i + 1, Word64.>> (p, 0w32)) end
    in
      loop (0, to64 c); normArr res
    end

  (* Knuth, The Art of Computer Programming vol. 2, section 4.3.1,
     Algorithm D, on base-2^32 limbs with the two-limb quotient estimate
     held in Word64.  Preconditions: b has at least two limbs and a > b.
     The step names D1..D8 are Knuth's. *)
  fun magDivModKnuth (a : mag, b : mag) : mag * mag =
    let
      val la = Vector.length a and n = Vector.length b
      val m = la - n
      (* D1: shift so the top divisor limb has its high bit set *)
      val s = 32 - limbBitLength (Vector.sub (b, n - 1))
      val sw = Word.fromInt s and rw = Word.fromInt (32 - s)
      fun shifted (get, len) i =
        if s = 0 then (if i < len then get i else 0w0)
        else Word32.orb (if i < len then Word32.<< (get i, sw) else 0w0,
                         if i > 0 then Word32.>> (get (i - 1), rw) else 0w0)
      val v = Array.tabulate (n, shifted (fn i => Vector.sub (b, i), n))
      val u = Array.tabulate (la + 1, shifted (fn i => Vector.sub (a, i), la))
      val q = Array.array (m + 1, 0w0 : limb)
      val vTop = to64 (Array.sub (v, n - 1))
      val vNext = to64 (Array.sub (v, n - 2))
      (* D3: estimate the quotient limb from the top two limbs of the running
         remainder, then correct it with the third; the result is the true
         limb or one more. *)
      fun estimate j =
        let
          val num = Word64.orb (Word64.<< (to64 (Array.sub (u, j + n)), 0w32),
                                to64 (Array.sub (u, j + n - 1)))
          val u2 = to64 (Array.sub (u, j + n - 2))
          fun fix (qh, rh) =
            if Word64.>= (rh, base64) then qh
            else if Word64.>= (qh, base64)
                    orelse Word64.> (Word64.* (qh, vNext),
                                     Word64.orb (Word64.<< (rh, 0w32), u2))
            then fix (Word64.- (qh, 0w1), Word64.+ (rh, vTop))
            else qh
          val qh0 = Word64.div (num, vTop)
        in
          fix (qh0, Word64.- (num, Word64.* (qh0, vTop)))
        end
      (* D4: u[j .. j+n] -= qh * v; true when the result went negative *)
      fun mulSub (j, qh) =
        let
          fun put (i, t, sub) =
            if Word64.>= (t, sub)
            then (Array.update (u, i, to32 (Word64.- (t, sub))); false)
            else (Array.update (u, i, to32 (Word64.- (Word64.+ (t, base64), sub))); true)
          fun loop (i, carry, borrow) =
            if i >= n
            then put (j + n, to64 (Array.sub (u, j + n)), Word64.+ (carry, borrow))
            else
              let
                val p = Word64.+ (Word64.* (qh, to64 (Array.sub (v, i))), carry)
                val sub = Word64.+ (Word64.andb (p, mask32), borrow)
                val neg = put (i + j, to64 (Array.sub (u, i + j)), sub)
              in
                loop (i + 1, Word64.>> (p, 0w32), if neg then 0w1 else 0w0)
              end
        in
          loop (0, 0w0, 0w0)
        end
      (* D6: add the divisor back once (the carry out of the top cancels the
         borrow left by D4) *)
      fun addBack j =
        let
          fun loop (i, carry) =
            if i >= n
            then Array.update (u, j + n,
                   to32 (Word64.+ (to64 (Array.sub (u, j + n)), carry)))
            else
              let val x = Word64.+ (Word64.+ (to64 (Array.sub (u, i + j)),
                                              to64 (Array.sub (v, i))), carry)
              in Array.update (u, i + j, to32 x); loop (i + 1, Word64.>> (x, 0w32)) end
        in
          loop (0, 0w0)
        end
      (* D2, D7: one quotient limb per step, most significant first *)
      fun step j =
        if j < 0 then ()
        else
          let
            val qh = estimate j
            val qh = if mulSub (j, qh) then (addBack j; Word64.- (qh, 0w1)) else qh
          in
            Array.update (q, j, to32 qh); step (j - 1)
          end
      val () = step m
      (* D8: undo the normalising shift on the remainder *)
      val r = Vector.tabulate (n, fn i =>
                if s = 0 then Array.sub (u, i)
                else Word32.orb (Word32.>> (Array.sub (u, i), sw),
                                 if i + 1 < n then Word32.<< (Array.sub (u, i + 1), rw)
                                 else 0w0))
    in
      (normArr q, normVec r)
    end

  (* Division of magnitudes; b must be non-zero.  Returns (quotient,
     remainder). *)
  fun magDivMod (a : mag, b : mag) : mag * mag =
    if magIsZero a then (empty, empty)
    else
      case magCompare (a, b) of
          LESS => (empty, a)
        | EQUAL => (oneMag, empty)
        | GREATER =>
            if Vector.length b = 1
            then
              let val (q, r) = magDivModSmall (a, Vector.sub (b, 0))
              in (q, if r = 0w0 then empty else Vector.fromList [r]) end
            else magDivModKnuth (a, b)

  (* ----- squaring and Montgomery reduction ----- *)

  (* a * a with each cross product a_i * a_j (i < j) formed once: sum the
     cross products, double, then add the squares on the diagonal. *)
  fun magSqr (a : mag) : mag =
    let
      val la = Vector.length a
    in
      if la = 0 then empty
      else if la >= karatsubaCutoff then magMul (a, a)
      else
        let
          val res = Array.array (2 * la, 0w0 : limb)
          fun cross i =
            if i >= la then ()
            else
              let
                val ai = to64 (Vector.sub (a, i))
                fun inner (j, carry) =
                  if j >= la then Array.update (res, i + la, to32 carry)
                  else
                    let
                      val p = Word64.+ (Word64.+ (Word64.* (ai, to64 (Vector.sub (a, j))),
                                                  to64 (Array.sub (res, i + j))), carry)
                    in
                      Array.update (res, i + j, to32 p);
                      inner (j + 1, Word64.>> (p, 0w32))
                    end
              in
                inner (i + 1, 0w0); cross (i + 1)
              end
          fun double (i, carry) =
            if i >= 2 * la then ()
            else
              let val w = Array.sub (res, i)
              in
                Array.update (res, i, Word32.orb (Word32.<< (w, 0w1), carry));
                double (i + 1, Word32.>> (w, 0w31))
              end
          fun diag (i, carry) =
            if i >= la then ()
            else
              let
                val ai = to64 (Vector.sub (a, i))
                val p = Word64.* (ai, ai)
                val lo = Word64.+ (Word64.+ (to64 (Array.sub (res, 2 * i)),
                                             Word64.andb (p, mask32)), carry)
                val hi = Word64.+ (Word64.+ (to64 (Array.sub (res, 2 * i + 1)),
                                             Word64.>> (p, 0w32)), Word64.>> (lo, 0w32))
              in
                Array.update (res, 2 * i, to32 lo);
                Array.update (res, 2 * i + 1, to32 hi);
                diag (i + 1, Word64.>> (hi, 0w32))
              end
        in
          cross 0; double (0, 0w0); diag (0, 0w0); normArr res
        end
    end

  (* -(n0^-1) mod 2^32 for odd n0, by Newton iteration: x <- x * (2 - n0 * x)
     doubles the number of correct low bits, and x = n0 is correct to 3. *)
  fun montInv (n0 : limb) : limb =
    let
      fun step (x, k) =
        if k = 0 then x
        else step (Word32.* (x, Word32.- (0w2, Word32.* (n0, x))), k - 1)
    in
      Word32.- (0w0, step (n0, 5))
    end

  (* Montgomery reduction (Menezes, van Oorschot and Vanstone, Handbook of
     Applied Cryptography, Algorithm 14.32): for odd n of k limbs, R = 2^(32k)
     and t < n * R, returns t * R^-1 mod n.  [n'] is [montInv] of the low limb
     of n. *)
  fun montRedc (t : mag, n : mag, n' : limb) : mag =
    let
      val k = Vector.length n
      val lt = Vector.length t
      val a = Array.tabulate (2 * k + 1, fn i => if i < lt then Vector.sub (t, i) else 0w0)
      fun outer i =
        if i >= k then ()
        else
          let
            val u = to64 (Word32.* (Array.sub (a, i), n'))
            fun inner (j, c) =
              if j >= k then c
              else
                let
                  val p = Word64.+ (Word64.+ (Word64.* (u, to64 (Vector.sub (n, j))),
                                              to64 (Array.sub (a, i + j))), c)
                in
                  Array.update (a, i + j, to32 p); inner (j + 1, Word64.>> (p, 0w32))
                end
            fun carryUp (idx, c) =
              if c = 0w0 then ()
              else
                let val x = Word64.+ (to64 (Array.sub (a, idx)), c)
                in Array.update (a, idx, to32 x); carryUp (idx + 1, Word64.>> (x, 0w32)) end
          in
            carryUp (i + k, inner (0, 0w0)); outer (i + 1)
          end
      val () = outer 0
      val r = normVec (Vector.tabulate (k + 1, fn i => Array.sub (a, i + k)))
    in
      if magCompare (r, n) = LESS then r else magSub (r, n)
    end

  (* b^e mod n for odd n > 1, b < n and e > 0, in Montgomery form
     (Handbook of Applied Cryptography, Algorithm 14.94 for the ladder and
     14.82 for the fixed 4-bit window used on longer exponents). *)
  fun montModpow (b : mag, e : mag, n : mag) : mag =
    let
      val k = Vector.length n
      val n' = montInv (Vector.sub (n, 0))
      fun toMont x = #2 (magDivMod (shiftLimbs (x, k), n))
      fun mmul (x, y) = montRedc (magMul (x, y), n, n')
      fun msqr x = montRedc (magSqr x, n, n')
      val g1 = toMont b
      val nbits = bitLength e
    in
      if nbits <= 64
      then
        let
          fun loop (i, acc) =
            if i < 0 then acc
            else
              let val acc2 = msqr acc
              in loop (i - 1, if testBit (e, i) then mmul (acc2, g1) else acc2) end
        in
          montRedc (loop (nbits - 2, g1), n, n')
        end
      else
        let
          val table = Array.array (16, toMont oneMag)
          fun fill i =
            if i > 15 then ()
            else (Array.update (table, i, mmul (Array.sub (table, i - 1), g1)); fill (i + 1))
          val () = fill 1
          fun nibble i =
            let fun b j = if testBit (e, 4 * i + j) then 1 else 0
            in b 0 + 2 * b 1 + 4 * b 2 + 8 * b 3 end
          fun loop (i, acc) =
            if i < 0 then acc
            else
              let
                val acc4 = msqr (msqr (msqr (msqr acc)))
                val w = nibble i
              in
                loop (i - 1, if w = 0 then acc4 else mmul (acc4, Array.sub (table, w)))
              end
          val top = Int.div (nbits - 1, 4)
        in
          montRedc (loop (top - 1, Array.sub (table, nibble top)), n, n')
        end
    end

  (* Binary (Stein) GCD on non-zero magnitudes. *)
  fun magGcd (a : mag, b : mag) : mag =
    let
      val shift = Int.min (trailingZeros a, trailingZeros b)
      fun loop (u, v) =
        let
          val v = shrBits (v, trailingZeros v)
          val (u, v) = if magCompare (u, v) = GREATER then (v, u) else (u, v)
          val d = magSub (v, u)
        in
          if magIsZero d then u else loop (u, d)
        end
      val u0 = shrBits (a, trailingZeros a)
    in
      shlBits (loop (u0, b), shift)
    end

  (* ===== sign-magnitude layer ===== *)

  datatype bigint = BI of Int.int * mag   (* sign in {~1,0,1}, magnitude *)

  fun mk (sgn, m) = if magIsZero m then BI (0, empty) else BI (sgn, m)

  val zeroB = BI (0, empty)
  val oneB  = BI (1, Vector.fromList [0w1])

  (* ----- conversions ----- *)

  (* Conversions go through base-2^16 chunks, which fit the host [Int] on every
     platform (32-bit MLton as well as Poly/ML's 63-bit Int -- both fixed-width;
     only IntInf is arbitrary precision), while the limbs themselves remain
     base-2^32. *)

  fun fromInt n =
    if n = 0 then zeroB
    else
      let
        val sgn = if n < 0 then ~1 else 1
        (* base-2^16 chunks, most significant first (built by prepending) *)
        fun chunks (n, acc) =
          if n = 0 then acc
          else chunks (Int.quot (n, 65536),
                       Word32.fromInt (Int.abs (Int.rem (n, 65536))) :: acc)
        val hiToLo = chunks (n, [])
        val loToHi = List.rev hiToLo          (* little-endian base-2^16 digits *)
        (* pack pairs of 16-bit chunks into 32-bit limbs *)
        fun pack ([], acc) = List.rev acc
          | pack ([lo], acc) = List.rev (lo :: acc)
          | pack (lo :: hi :: rest, acc) =
              pack (rest, Word32.orb (lo, Word32.<< (hi, 0w16)) :: acc)
        val limbs = pack (loToHi, [])
      in
        mk (sgn, normVec (Vector.fromList limbs))
      end

  fun toInt (BI (sgn, mag)) =
    let
      fun horner (acc, w) =
        let
          val lo = Word32.toInt (Word32.andb (w, 0wxFFFF))
          val hi = Word32.toInt (Word32.>> (w, 0w16))
        in
          (acc * 65536 + sgn * hi) * 65536 + sgn * lo
        end
      fun loop (i, acc) =
        if i < 0 then acc else loop (i - 1, horner (acc, Vector.sub (mag, i)))
    in
      SOME (loop (Vector.length mag - 1, 0)) handle Overflow => NONE
    end

  (* ----- comparison / sign / abs ----- *)

  fun compare (BI (sa, ma), BI (sb, mb)) =
    if sa <> sb then Int.compare (sa, sb)
    else
      case sa of
          0 => EQUAL
        | 1 => magCompare (ma, mb)
        | _ => magCompare (mb, ma)

  fun sign (BI (s, _)) = fromInt s
  fun absB (BI (s, m)) = if s = 0 then zeroB else BI (1, m)
  fun negate (BI (s, m)) = BI (~s, m)

  (* ----- additive arithmetic ----- *)

  fun add (BI (sa, ma), BI (sb, mb)) =
    if sa = 0 then BI (sb, mb)
    else if sb = 0 then BI (sa, ma)
    else if sa = sb then mk (sa, magAdd (ma, mb))
    else
      case magCompare (ma, mb) of
          EQUAL => zeroB
        | GREATER => mk (sa, magSub (ma, mb))
        | LESS => mk (sb, magSub (mb, ma))

  fun sub (a, b) = add (a, negate b)

  fun mul (BI (sa, ma), BI (sb, mb)) =
    if sa = 0 orelse sb = 0 then zeroB
    else mk (sa * sb, magMul (ma, mb))

  (* ----- division ----- *)

  fun quotRem (BI (sa, ma), BI (sb, mb)) =
    if sb = 0 then raise Div
    else if sa = 0 then (zeroB, zeroB)
    else
      let
        val (q, r) = magDivMod (ma, mb)
      in
        (mk (sa * sb, q), mk (sa, r))
      end

  fun divMod (a as BI (sa, _), b as BI (sb, _)) =
    if sb = 0 then raise Div
    else
      let
        val (q, r) = quotRem (a, b)
      in
        case r of
            BI (0, _) => (q, r)
          | _ => if sa = sb then (q, r)
                 else (sub (q, oneB), add (r, b))
      end

  (* ----- string output ----- *)

  fun digitChar d =
    if d < 10 then Char.chr (Char.ord #"0" + d)
    else Char.chr (Char.ord #"a" + (d - 10))

  (* The largest power r^k below 2^32, with k: digits are peeled off, and
     parsed, k at a time with one-limb arithmetic. *)
  fun radixChunk r : limb * Int.int =
    let
      val r64 = Word64.fromInt r
      fun loop (p, k) =
        let val p' = Word64.* (p, r64)
        in if Word64.>= (p', base64) then (to32 p, k) else loop (p', k + 1) end
    in
      loop (r64, 1)
    end

  (* Bits per digit when r is 2, 4, 8, 16 or 32; 0 for any other radix. *)
  fun radixBits r =
    case r of 2 => 1 | 4 => 2 | 8 => 3 | 16 => 4 | 32 => 5 | _ => 0

  (* Digits of a non-zero magnitude in radix 2^b, most significant first:
     each digit is b consecutive bits, read straight out of the limbs, so
     the whole conversion is linear. *)
  fun magToStringPow2 (b, mag : mag) : string =
    let
      val n = Vector.length mag
      val nd = Int.div (bitLength mag + b - 1, b)
      val mask = Word32.- (Word32.<< (0w1, Word.fromInt b), 0w1)
      fun limb i = if i < n then Vector.sub (mag, i) else 0w0
      fun digit i =
        let
          val p = i * b                      (* below bitLength mag *)
          val li = Int.div (p, 32) and bi = Int.mod (p, 32)
          val lo = Word32.>> (limb li, Word.fromInt bi)
          val hi = if bi + b > 32 then Word32.<< (limb (li + 1), Word.fromInt (32 - bi))
                   else 0w0
        in
          Word32.toInt (Word32.andb (Word32.orb (lo, hi), mask))
        end
    in
      CharVector.tabulate (nd, fn j => digitChar (digit (nd - 1 - j)))
    end

  (* Digits of a non-zero magnitude in radix r (2 <= r <= 36), most
     significant first. *)
  fun magToString (r, mag : mag) : string =
    if radixBits r > 0 then magToStringPow2 (radixBits r, mag)
    else
    let
      val (chunk, k) = radixChunk r
      val r32 = Word32.fromInt r
      (* prepend the digits of one chunk: exactly k of them, or only the
         significant ones for the top chunk *)
      fun emit (w, left, pad, acc) =
        if left = 0 orelse (not pad andalso w = 0w0) then acc
        else emit (Word32.div (w, r32), left - 1, pad,
                   digitChar (Word32.toInt (Word32.mod (w, r32))) :: acc)
      fun loop (m, acc) =
        let val (q, rem) = magDivModSmall (m, chunk)
        in
          if magIsZero q then emit (rem, k, false, acc)
          else loop (q, emit (rem, k, true, acc))
        end
    in
      String.implode (loop (mag, []))
    end

  fun toStringBase r n =
    if r < 2 orelse r > 36 then raise Domain
    else
      case n of
          BI (0, _) => "0"
        | BI (sgn, mag) =>
            if sgn < 0 then "~" ^ magToString (r, mag) else magToString (r, mag)

  fun toStringRadix radix n =
    case toInt radix of
        SOME r => toStringBase r n
      | NONE => raise Domain

  fun toString n = toStringBase 10 n

  (* ----- string input ----- *)

  val tenB = fromInt 10

  (* The value of a digit character in radices up to 36, either letter case;
     36 for anything else. *)
  fun digitVal c =
    if Char.isDigit c then Char.ord c - Char.ord #"0"
    else if Char.isLower c then Char.ord c - Char.ord #"a" + 10
    else if Char.isUpper c then Char.ord c - Char.ord #"A" + 10
    else 36

  (* Parse str[start ..] as radix-r digits; NONE on a character that is not
     a digit of that radix.  Precondition: start < size str. *)
  fun parseMagPow2 (b, str, start) : mag option =
    let
      val n = String.size str
      val r = Word32.toInt (Word32.<< (0w1, Word.fromInt b))
      val nd = n - start
      (* ceil (nd * b / 32) limbs, and one more so a digit that straddles a
         limb boundary always has somewhere to put its high part; written
         so that nothing exceeds nd *)
      val nlimbs = Int.div (nd, 32) * b + Int.div (Int.mod (nd, 32) * b + 31, 32) + 1
      val res = Array.array (nlimbs, 0w0 : limb)
      fun orInto (i, w) = Array.update (res, i, Word32.orb (Array.sub (res, i), w))
      (* i walks the string from its last character; (li, bi) is the limb
         and bit at which that digit starts *)
      fun loop (i, li, bi) =
        if i < start then SOME (normArr res)
        else
          let val d = digitVal (String.sub (str, i))
          in
            if d >= r then NONE
            else
              let
                val w = Word32.fromInt d
                val () = orInto (li, Word32.<< (w, Word.fromInt bi))
                val () = if bi + b > 32
                         then orInto (li + 1, Word32.>> (w, Word.fromInt (32 - bi)))
                         else ()
                val bi' = bi + b
              in
                if bi' >= 32 then loop (i - 1, li + 1, bi' - 32) else loop (i - 1, li, bi')
              end
          end
    in
      loop (n - 1, 0, 0)
    end

  fun parseMag (r, str, start) : mag option =
    if radixBits r > 0 then parseMagPow2 (radixBits r, str, start)
    else
    let
      val n = String.size str
      val (_, k) = radixChunk r
      val r32 = Word32.fromInt r
      fun loop (i, m, cv, cp, cnt) =
        if i >= n
        then SOME (if cnt = 0 then m else magMulAddSmall (m, cp, cv))
        else
          let val d = digitVal (String.sub (str, i))
          in
            if d >= r then NONE
            else
              let
                val cv = Word32.+ (Word32.* (cv, r32), Word32.fromInt d)
                val cp = Word32.* (cp, r32)
              in
                if cnt + 1 = k
                then loop (i + 1, magMulAddSmall (m, cp, cv), 0w0, 0w1, 0)
                else loop (i + 1, m, cv, cp, cnt + 1)
              end
          end
    in
      loop (start, empty, 0w0, 0w1, 0)
    end

  fun fromStringRadix r str =
    if r < 2 orelse r > 36 then raise Domain
    else
      let
        val n = String.size str
      in
        if n = 0 then NONE
        else
          let
            val c0 = String.sub (str, 0)
            val (neg, start) =
              if c0 = #"~" orelse c0 = #"-" then (true, 1)
              else if c0 = #"+" then (false, 1)
              else (false, 0)
          in
            if start >= n then NONE
            else
              case parseMag (r, str, start) of
                  NONE => NONE
                | SOME m => SOME (mk (if neg then ~1 else 1, m))
          end
      end

  fun fromString str = fromStringRadix 10 str

  (* ----- powers ----- *)

  fun sqrB (BI (s, m)) = if s = 0 then zeroB else BI (1, magSqr m)

  (* b raised to the non-negative exponent held in the magnitude me *)
  fun powMag (b, me : mag) =
    let
      val nbits = bitLength me
      fun loop (i, acc) =
        if i < 0 then acc
        else
          let val acc2 = sqrB acc
          in loop (i - 1, if testBit (me, i) then mul (acc2, b) else acc2) end
    in
      loop (nbits - 1, oneB)
    end

  fun pow (b, e) =
    let
      val BI (se, me) = e
    in
      if se < 0 then raise Domain
      else if se = 0 then oneB
      else powMag (b, me)
    end

  fun powInt (b, e) =
    if e < 0 then raise Domain
    else if e = 0 then oneB
    else let val BI (_, me) = fromInt e in powMag (b, me) end

  fun gcd (a, b) =
    let
      val BI (sa, ma) = absB a
      val BI (sb, mb) = absB b
    in
      if sa = 0 then absB b
      else if sb = 0 then absB a
      else if Vector.length ma = Vector.length mb then BI (1, magGcd (ma, mb))
      else
        (* Operands of different lengths: one Euclidean step,
           gcd (x, y) = gcd (y, x mod y), brings them to the same size, so
           the binary loop never runs one pass per bit of the excess. *)
        let
          val (big, small) = if Vector.length ma > Vector.length mb then (ma, mb) else (mb, ma)
          val r = #2 (magDivMod (big, small))
        in
          BI (1, if magIsZero r then small else magGcd (small, r))
        end
    end

  fun modpow (b, e, m) =
    let
      val BI (se, me) = e
    in
      if se < 0 then raise Domain
      else
        case compare (m, oneB) of
            LESS => raise Div                 (* m <= 0 *)
          | EQUAL => zeroB                     (* anything mod 1 = 0 *)
          | GREATER =>
              let
                val BI (_, mm) = m
                val BI (_, b0) = #2 (divMod (b, m))   (* floored: residue in [0, m) *)
              in
                if se = 0 then oneB
                else if magIsZero b0 then zeroB
                else if testBit (mm, 0) then mk (1, montModpow (b0, me, mm))
                else
                  (* even modulus: square-and-multiply with a division per step *)
                  let
                    fun reduce x = #2 (magDivMod (x, mm))
                    fun loop (i, acc) =
                      if i < 0 then acc
                      else
                        let val acc2 = reduce (magSqr acc)
                        in loop (i - 1, if testBit (me, i) then reduce (magMul (acc2, b0)) else acc2) end
                  in
                    mk (1, loop (bitLength me - 2, b0))
                  end
              end
    end

  (* ----- fixed-base Miller-Rabin ----- *)

  val witnessBases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]

  fun usesAllBases rounds =
    case toInt rounds of
        SOME r => r >= List.length witnessBases
      | NONE => true

  fun millerRabin (n, rounds) =
    let
      val twoB = fromInt 2
    in
      case compare (n, twoB) of
          LESS => false                        (* n < 2 *)
        | EQUAL => true                        (* n = 2 *)
        | GREATER =>
            let
              val BI (_, mn) = n
            in
              if not (testBit (mn, 0)) then false   (* even and > 2 *)
              else
                let
                  val nMinus1 = sub (n, oneB)
                  val BI (_, mnm1) = nMinus1
                  val sShift = trailingZeros mnm1
                  val d = BI (1, shrBits (mnm1, sShift))    (* n-1 = d * 2^sShift *)
                  val howMany =
                    case toInt rounds of
                        SOME r => Int.max (1, Int.min (r, List.length witnessBases))
                      | NONE => List.length witnessBases
                  val bases = List.take (witnessBases, howMany)
                  (* one Miller-Rabin trial; true => "probably prime" for this base *)
                  fun trial a0 =
                    let
                      val a = fromInt a0
                    in
                      if compare (a, nMinus1) <> LESS then true   (* skip a >= n-1 *)
                      else
                        let
                          val x0 = modpow (a, d, n)
                        in
                          if compare (x0, oneB) = EQUAL orelse compare (x0, nMinus1) = EQUAL
                          then true
                          else
                            let
                              fun sq (j, x) =
                                if j <= 0 then false
                                else
                                  let val x2 = #2 (divMod (mul (x, x), n))
                                  in
                                    if compare (x2, nMinus1) = EQUAL then true
                                    else if compare (x2, oneB) = EQUAL then false
                                    else sq (j - 1, x2)
                                  end
                            in sq (sShift - 1, x0) end
                        end
                    end
                  fun allTrials [] = true
                    | allTrials (a :: rest) = trial a andalso allTrials rest
                in
                  allTrials bases
                end
            end
    end

  (* ===== additive extensions ===== *)

  val twoB = fromInt 2

  (* ----- bitwise operations (infinite two's complement) ----- *)

  fun magLimb (m : mag, i) : limb =
    if i < Vector.length m then Vector.sub (m, i) else 0w0

  (* (isNeg, i-th limb of the infinite two's complement of n).  For a negative
     value with magnitude m, the two's complement is ~(m - 1), so each limb is
     the bitwise complement of the corresponding limb of (m - 1); beyond the
     length of (m - 1) the complement yields all-ones, the correct sign fill. *)
  fun tcView (BI (s, m)) =
    if s >= 0 then (false, fn i => magLimb (m, i))
    else
      let val m1 = magSub (m, oneMag)
      in (true, fn i => Word32.notb (magLimb (m1, i))) end

  fun bitwise opf (a as BI (_, ma), b as BI (_, mb)) =
    let
      val (na, fa) = tcView a
      val (nb, fb) = tcView b
      val extA : limb = if na then 0wxFFFFFFFF else 0w0
      val extB : limb = if nb then 0wxFFFFFFFF else 0w0
      val resNeg = opf (extA, extB) = (0wxFFFFFFFF : limb)
      val n = Int.max (Vector.length ma, Vector.length mb) + 1
      val r = Array.tabulate (n, fn i => opf (fa i, fb i))
    in
      if not resNeg then mk (1, normArr r)
      else
        (* result is negative: recover its magnitude as ~r + 1 *)
        let
          val res = Array.array (n, 0w0 : limb)
          fun loop (i, carry) =
            if i >= n then ()
            else
              let val x = Word64.+ (to64 (Word32.notb (Array.sub (r, i))), carry)
              in Array.update (res, i, to32 x); loop (i + 1, Word64.>> (x, 0w32)) end
        in
          loop (0, 0w1); mk (~1, normArr res)
        end
    end

  fun andbB (a, b) = bitwise Word32.andb (a, b)
  fun orbB  (a, b) = bitwise Word32.orb  (a, b)
  fun xorbB (a, b) = bitwise Word32.xorb (a, b)
  fun notbB n = negate (add (n, oneB))            (* ~n - 1 *)

  fun shlB (n, k) =
    if k < 0 then raise Domain
    else let val BI (s, m) = n in mk (s, shlBits (m, k)) end

  (* Arithmetic (floored) right shift: `shr (n, k) = floor (n / 2^k)`, i.e.
     `IntInf.div (n, 2^k)`. This is the correct sign-extending shift and matches
     MLton's `IntInf.~>>`; note Poly/ML 5.9.2's `IntInf.~>>` is buggy for large
     negatives (it truncates toward zero), so this implementation is the
     portable, correct one. *)
  fun shrB (n, k) =
    if k < 0 then raise Domain
    else
      let val BI (s, m) = n
      in
        if s >= 0 then mk (s, shrBits (m, k))
        else
          let
            val q = shrBits (m, k)
            val exact = magCompare (shlBits (q, k), m) = EQUAL
          in
            if exact then mk (~1, q) else mk (~1, magAdd (q, oneMag))
          end
      end

  fun bitLengthOf (BI (_, m)) = bitLength m

  fun bitB (n, i) =
    if i < 0 then raise Domain
    else
      let
        val (_, lf) = tcView n
        val li = Int.div (i, 32) and bi = Int.mod (i, 32)
      in
        Word32.andb (Word32.>> (lf li, Word.fromInt bi), 0w1) = 0w1
      end

  fun setBitB (n, i) = orbB (n, shlB (oneB, i))
  fun clearBitB (n, i) = if bitB (n, i) then xorbB (n, shlB (oneB, i)) else n

  fun popcountB n =
    let
      val BI (_, m) = absB n
      fun limbPop (w, acc) =
        if w = 0w0 then acc
        else limbPop (Word32.>> (w, 0w1),
                      acc + (if Word32.andb (w, 0w1) = 0w1 then 1 else 0))
      fun loop (i, acc) =
        if i >= Vector.length m then acc
        else loop (i + 1, limbPop (Vector.sub (m, i), acc))
    in loop (0, 0) end

  (* ----- integer roots ----- *)

  fun isqrtB n =
    case compare (n, zeroB) of
        LESS => raise Domain
      | EQUAL => zeroB
      | GREATER =>
          let
            val bl = bitLengthOf n
            val x0 = shlB (oneB, Int.div (bl + 1, 2))    (* x0 >= floor(sqrt n) *)
            fun loop x =
              let val y = #1 (divMod (add (x, #1 (divMod (n, x))), twoB))
              in if compare (y, x) = LESS then loop y else x end
          in loop x0 end

  fun nthRootB (k, n) =
    if k < 1 then raise Domain
    else if compare (n, zeroB) = LESS then raise Domain
    else if k = 1 then n
    else if compare (n, zeroB) = EQUAL then zeroB
    (* n < 2^(bitLength n) <= 2^k, so the root is 1; answered before any
       arithmetic on k, which may be as large as Int.maxInt *)
    else if k >= bitLengthOf n then oneB
    else if k = 2 then isqrtB n
    else
      let
        val kB = fromInt k
        val km1 = fromInt (k - 1)
        val bl = bitLengthOf n
        val x0 = shlB (oneB, Int.div (bl - 1, k) + 2)    (* upper bound *)
        fun newton x =
          let
            val xk1 = pow (x, km1)
            val y = #1 (divMod (add (mul (km1, x), #1 (divMod (n, xk1))), kB))
          in if compare (y, x) = LESS then newton y else x end
        val approx = newton x0
        (* tighten to the exact floor with bounded correction steps *)
        fun down x = if compare (pow (x, kB), n) = GREATER then down (sub (x, oneB)) else x
        val x1 = down approx
        fun up x = if compare (pow (add (x, oneB), kB), n) <> GREATER then up (add (x, oneB)) else x
      in up x1 end

  (* ----- strong Lucas test and the public primality test ----- *)

  (* Jacobi symbol (a/n) for odd n > 0. *)
  fun jacobi (a, n) =
    let
      fun low (BI (_, m), mask) = Word32.andb (magLimb (m, 0), mask)
      fun loop (a, n, t) =       (* a in [0, n), n odd *)
        case a of
            BI (0, _) => if compare (n, oneB) = EQUAL then t else 0
          | BI (_, ma) =>
              let
                val z = trailingZeros ma
                val a' = BI (1, shrBits (ma, z))
                val n8 = low (n, 0w7)
                val t1 = if Int.mod (z, 2) = 1 andalso (n8 = 0w3 orelse n8 = 0w5)
                         then Int.~ t else t
                val t2 = if low (a', 0w3) = 0w3 andalso low (n, 0w3) = 0w3
                         then Int.~ t1 else t1
              in
                loop (#2 (divMod (n, a')), a', t2)
              end
    in
      loop (#2 (divMod (a, n)), n, 1)
    end

  (* Strong Lucas probable-prime test with Selfridge's parameters (P = 1,
     Q = (1 - D) / 4 for the first D in 5, ~7, 9, ~11, ... with (D/n) = ~1),
     for odd n larger than any D tried.  A perfect square has no such D, so
     squares are rejected first. *)
  fun strongLucas n =
    let
      val root = isqrtB n
      fun findD d =
        case jacobi (fromInt d, n) of
            ~1 => SOME d
          | 0 => NONE                       (* d shares a factor with n *)
          | _ => findD (if d > 0 then Int.~ (d + 2) else Int.~ d + 2)
    in
      if compare (mul (root, root), n) = EQUAL then false
      else
        case findD 5 of
            NONE => false
          | SOME d =>
              let
                fun reduce x = #2 (divMod (x, n))
                fun half x =                (* x / 2 mod n, for x in [0, n) *)
                  if bitB (x, 0) then shrB (add (x, n), 1) else shrB (x, 1)
                val dB = fromInt d
                val q = reduce (fromInt (Int.div (1 - d, 4)))
                val BI (_, mnp1) = add (n, oneB)
                val s = trailingZeros mnp1
                val k = shrBits (mnp1, s)   (* n+1 = k * 2^s *)
                fun nextV (v, qk) = reduce (sub (mul (v, v), add (qk, qk)))
                (* left-to-right ladder on (U_j, V_j, Q^j) *)
                fun ladder (i, u, v, qk) =
                  if i < 0 then (u, v, qk)
                  else
                    let
                      val u2 = reduce (mul (u, v))
                      val v2 = nextV (v, qk)
                      val q2 = reduce (mul (qk, qk))
                    in
                      if testBit (k, i)
                      then ladder (i - 1, half (reduce (add (u2, v2))),
                                   half (reduce (add (mul (dB, u2), v2))),
                                   reduce (mul (q2, q)))
                      else ladder (i - 1, u2, v2, q2)
                    end
                val (u, v, qk) = ladder (bitLength k - 2, oneB, oneB, q)
                fun isZero (BI (sgn, _)) = sgn = 0
                (* some V_(k * 2^r) = 0 with 0 <= r < s *)
                fun anyV (r, v, qk) =
                  r < s andalso
                  (isZero v orelse anyV (r + 1, nextV (v, qk), reduce (mul (qk, qk))))
              in
                isZero u orelse anyV (0, v, qk)
              end
    end

  (* The least composite that is a strong probable prime to every base in
     [witnessBases] (Sorenson and Webster; OEIS A014233).  Below it the full
     base set is a proof; from it on, a strong Lucas test is added. *)
  val witnessLimit = valOf (fromString "318665857834031151167461")

  fun isProbablePrime (n, rounds) =
    millerRabin (n, rounds)
    andalso (not (usesAllBases rounds)
             orelse compare (n, witnessLimit) = LESS
             orelse strongLucas n)

  (* ----- byte serialization ----- *)

  fun byteOfLimb (w : limb, shift) =
    Word8.fromLarge (Word32.toLarge (Word32.andb (Word32.>> (w, Word.fromInt shift), 0wxFF)))

  (* byte [idx] of a magnitude, counting from the least significant *)
  fun magByte (m : mag, idx) = byteOfLimb (magLimb (m, Int.div (idx, 4)), Int.mod (idx, 4) * 8)

  fun magByteLength (m : mag) = Int.div (bitLength m + 7, 8)

  fun toBytesB n =
    let
      val BI (_, m) = n
      val nbytes = magByteLength m
    in
      Word8Vector.tabulate (nbytes, fn j => magByte (m, nbytes - 1 - j))
    end

  fun toBytesLEB n =
    let val BI (_, m) = n
    in Word8Vector.tabulate (magByteLength m, fn j => magByte (m, j)) end

  fun toBytesPaddedB (n, len) =
    let
      val BI (_, m) = n
    in
      if len < 0 orelse magByteLength m > len then raise Size
      else Word8Vector.tabulate (len, fn j => magByte (m, len - 1 - j))
    end

  (* Pack n bytes, four to a limb; [get idx] is the byte of weight 256^idx. *)
  fun magOfBytes (n, get : Int.int -> Word8.word) : mag =
    let
      fun b idx =
        if idx < n then Word32.fromLarge (Word8.toLarge (get idx)) else 0w0
      fun limbAt i =
        Word32.orb (Word32.orb (b (4 * i), Word32.<< (b (4 * i + 1), 0w8)),
                    Word32.orb (Word32.<< (b (4 * i + 2), 0w16),
                                Word32.<< (b (4 * i + 3), 0w24)))
    in
      normVec (Vector.tabulate (Int.div (n + 3, 4), limbAt))
    end

  fun fromBytesB v =
    let val n = Word8Vector.length v
    in mk (1, magOfBytes (n, fn idx => Word8Vector.sub (v, n - 1 - idx))) end

  fun fromBytesLEB v =
    mk (1, magOfBytes (Word8Vector.length v, fn idx => Word8Vector.sub (v, idx)))

  (* Minimal big-endian two's complement, the content octets of a DER
     INTEGER (ITU-T X.690, section 8.3): the shortest string whose top bit
     is the sign.  n >= 0 needs bitLength n + 1 bits and n < 0 needs
     bitLength (~n - 1) + 1. *)
  fun toBytesSignedB n =
    let
      val (neg, limbOf) = tcView n
      val bits = case n of
                     BI (~1, m) => bitLength (magSub (m, oneMag))
                   | BI (_, m) => bitLength m
      val nbytes = Int.div (bits, 8) + 1
      fun byteAt j =
        let val idx = nbytes - 1 - j
        in byteOfLimb (limbOf (Int.div (idx, 4)), Int.mod (idx, 4) * 8) end
    in
      ignore neg; Word8Vector.tabulate (nbytes, byteAt)
    end

  fun fromBytesSignedB v =
    let
      val n = Word8Vector.length v
      val u = fromBytesB v
    in
      if n > 0 andalso Word8.andb (Word8Vector.sub (v, 0), 0wx80) <> 0w0
      then sub (u, BI (1, shlBits (oneMag, 8 * n)))
      else u
    end

  (* ----- host-integer spellings, Basis-style text and IntInf interop ----- *)

  fun signum (BI (s, _)) = s

  fun log2B (BI (s, m)) = if s <= 0 then raise Domain else bitLength m - 1

  fun radixInt StringCvt.BIN = 2
    | radixInt StringCvt.OCT = 8
    | radixInt StringCvt.DEC = 10
    | radixInt StringCvt.HEX = 16

  fun fmtB radix n =
    case radix of
        StringCvt.HEX => String.map Char.toUpper (toStringBase 16 n)
      | _ => toStringBase (radixInt radix) n

  (* As INTEGER.scan in the Basis Library: skip leading whitespace, take an
     optional sign (~, - or +), for HEX an optional 0x or 0X that is followed
     by a hex digit, then the longest run of digits.  NONE when there is no
     digit. *)
  fun scanB radix getc src =
    let
      val r = radixInt radix
      fun isDig c = digitVal c < r
      val src = StringCvt.skipWS getc src
      val (neg, src) =
        case getc src of
            SOME (c, rest) =>
              if c = #"~" orelse c = #"-" then (true, rest)
              else if c = #"+" then (false, rest)
              else (false, src)
          | NONE => (false, src)
      val src =
        if r <> 16 then src
        else
          case getc src of
              SOME (#"0", s1) =>
                (case getc s1 of
                     SOME (x, s2) =>
                       if x = #"x" orelse x = #"X"
                       then (case getc s2 of
                                 SOME (d, _) => if isDig d then s2 else src
                               | NONE => src)
                       else src
                   | NONE => src)
            | _ => src
      fun digits (src, acc) =
        case getc src of
            SOME (c, rest) => if isDig c then digits (rest, c :: acc) else (acc, src)
          | NONE => (acc, src)
    in
      case digits (src, []) of
          ([], _) => NONE
        | (acc, rest) =>
            (case parseMag (r, String.implode (List.rev acc), 0) of
                 SOME m => SOME (mk (if neg then ~1 else 1, m), rest)
               | NONE => NONE)
    end

  (* [toLarge] and [fromLarge] are the only places in this library that
     touch [IntInf]; everything they need from it is inside this [local].

     Both split the limbs in half and recurse, joining or cutting the halves
     with [IntInf.<<] and [IntInf.~>>], which are linear, so a conversion of
     n limbs costs O(n log n) rather than the O(n^2) of one multiply or
     divide per limb.  Only non-negative values are ever shifted (Poly/ML
     5.9.2's [IntInf.~>>] rounds large negatives the wrong way), and no
     [IntInf] bitwise operation is used. *)
  local
    val zeroL : IntInf.int = IntInf.fromInt 0
    val two32L : IntInf.int = IntInf.pow (2, 32)
    val leafLimbs = 8
    fun limbBits k = Word.fromInt (32 * k)
  in
    fun toLargeB (BI (s, m)) : IntInf.int =
      let
        (* value of limbs [lo, lo + n) *)
        fun conv (lo, n) =
          if n <= leafLimbs
          then
            let
              fun horner (i, acc) =
                if i < lo then acc
                else horner (i - 1, IntInf.+ (IntInf.* (acc, two32L),
                                              Word32.toLargeInt (Vector.sub (m, i))))
            in
              horner (lo + n - 1, zeroL)
            end
          else
            let val h = Int.div (n, 2)
            in IntInf.+ (conv (lo, h), IntInf.<< (conv (lo + h, n - h), limbBits h)) end
        val mag = conv (0, Vector.length m)
      in
        if s < 0 then IntInf.~ mag else mag
      end

    fun fromLargeB (x : IntInf.int) =
      if x = zeroL then zeroB
      else
        let
          val a = IntInf.abs x
          val n = Int.div (IntInf.log2 a, 32) + 1
          val res = Array.array (n, 0w0 : limb)
          (* store 0 <= v < 2^(32 * cnt) in limbs [off, off + cnt) *)
          fun fill (v, off, cnt) =
            if cnt <= leafLimbs
            then
              let
                fun peel (v, i) =
                  if v = zeroL then ()
                  else
                    let val (q, r) = IntInf.quotRem (v, two32L)
                    in Array.update (res, i, Word32.fromLargeInt r); peel (q, i + 1) end
              in
                peel (v, off)
              end
            else
              let
                val h = Int.div (cnt, 2)
                val hi = IntInf.~>> (v, limbBits h)
                val lo = IntInf.- (v, IntInf.<< (hi, limbBits h))
              in
                fill (lo, off, h); fill (hi, off + h, cnt - h)
              end
        in
          fill (a, 0, n);
          mk (if IntInf.< (x, zeroL) then ~1 else 1, normArr res)
        end
  end

  (* ----- comparison and division conveniences ----- *)

  fun isZeroB (BI (s, _)) = s = 0
  fun isOddB (BI (_, m)) = testBit (m, 0)
  fun isEvenB n = not (isOddB n)
  fun ltB (a, b) = compare (a, b) = LESS
  fun leB (a, b) = compare (a, b) <> GREATER
  fun gtB (a, b) = compare (a, b) = GREATER
  fun geB (a, b) = compare (a, b) <> LESS
  fun minB (a, b) = if ltB (b, a) then b else a
  fun maxB (a, b) = if ltB (a, b) then b else a
  fun divB (a, b) = #1 (divMod (a, b))
  fun modB (a, b) = #2 (divMod (a, b))
  fun quotB (a, b) = #1 (quotRem (a, b))
  fun remB (a, b) = #2 (quotRem (a, b))
  fun sameSignB (BI (sa, _), BI (sb, _)) = sa = sb

  (* ----- number-theory primitives ----- *)

  (* Extended Euclid: (g, x, y) with a*x + b*y = g = gcd (a, b) >= 0. *)
  fun extGcdB (a, b) =
    let
      fun loop (r0, r1, s0, s1, t0, t1) =
        if isZeroB r1 then (r0, s0, t0)
        else
          let val (q, r2) = quotRem (r0, r1)
          in loop (r1, r2, s1, sub (s0, mul (q, s1)), t1, sub (t0, mul (q, t1))) end
      val (g, x, y) = loop (absB a, absB b, oneB, zeroB, zeroB, oneB)
    in
      (g, if signum a < 0 then negate x else x, if signum b < 0 then negate y else y)
    end

  fun modInverseB (a, m) =
    if signum m <= 0 then raise Div
    else
      let
        fun loop (r0, r1, s0, s1) =
          if isZeroB r1 then (r0, s0)
          else
            let val (q, r2) = quotRem (r0, r1)
            in loop (r1, r2, s1, sub (s0, mul (q, s1))) end
        val (g, x) = loop (modB (a, m), m, oneB, zeroB)
      in
        if compare (g, oneB) = EQUAL then SOME (modB (x, m)) else NONE
      end

  fun lcmB (a, b) =
    if isZeroB a orelse isZeroB b then zeroB
    else mul (divB (absB a, gcd (a, b)), absB b)

  fun isSquareB n =
    case n of
        BI (~1, _) => false
      | BI (0, _) => true
      | BI (_, m) =>
          let
            (* squares are 0, 1, 4 or 9 modulo 16 *)
            val low = Word32.andb (Vector.sub (m, 0), 0wxF)
          in
            (low = 0w0 orelse low = 0w1 orelse low = 0w4 orelse low = 0w9)
            andalso (let val r = isqrtB n in compare (sqrB r, n) = EQUAL end)
          end

  fun jacobiB (a, n) =
    if signum n <= 0 orelse isEvenB n then raise Domain else jacobi (a, n)

  fun isPrimeB n = isProbablePrime (n, fromInt 12)

  (* 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29, the largest product of
     consecutive odd primes that fits one limb *)
  val smallPrimeProduct : limb = 0w3234846615
  val smallOddPrimes : limb list = [0w3, 0w5, 0w7, 0w11, 0w13, 0w17, 0w19, 0w23, 0w29]

  (* The least prime greater than n.  Candidates with a factor up to 29 are
     discarded by one single-limb division before the full test. *)
  fun nextPrimeB n =
    if compare (n, twoB) = LESS then twoB
    else
      let
        val thirty = fromInt 30
        fun hasSmallFactor (BI (_, m)) =
          let val (_, r) = magDivModSmall (m, smallPrimeProduct)
          in List.exists (fn p => Word32.mod (r, p) = 0w0) smallOddPrimes end
        fun search c =
          if compare (c, thirty) = GREATER andalso hasSmallFactor c
          then search (add (c, twoB))
          else if isPrimeB c then c
          else search (add (c, twoB))
        val c = add (n, oneB)
      in
        search (if isEvenB c then add (c, oneB) else c)
      end

  (* ----- public names ----- *)

  type int = bigint
  val op~ = negate
  val op+ = add
  val op- = sub
  val op* = mul
  val abs = absB

  val isqrt = isqrtB
  val sqrt = isqrtB
  val nthRoot = nthRootB
  val andb = andbB
  val orb = orbB
  val xorb = xorbB
  val notb = notbB
  val shl = shlB
  val shr = shrB
  val bit = bitB
  val testBit = bitB
  val setBit = setBitB
  val clearBit = clearBitB
  val popcount = popcountB
  val bitLength = bitLengthOf
  val toBytes = toBytesB
  val fromBytes = fromBytesB
  val toBytesPadded = toBytesPaddedB
  val toBytesLE = toBytesLEB
  val fromBytesLE = fromBytesLEB
  val toBytesSigned = toBytesSignedB
  val fromBytesSigned = fromBytesSignedB

  val fmt = fmtB
  val scan = scanB
  val toLarge = toLargeB
  val fromLarge = fromLargeB
  val log2 = log2B

  val zero = zeroB
  val one = oneB
  val isZero = isZeroB
  val isEven = isEvenB
  val isOdd = isOddB
  val sameSign = sameSignB
  val extGcd = extGcdB
  val modInverse = modInverseB
  val lcm = lcmB
  val isSquare = isSquareB
  val isPrime = isPrimeB
  val nextPrime = nextPrimeB
  val jacobi = jacobiB

  (* Defined last: from here on these names no longer mean the host-integer
     operations. *)
  val min = minB
  val max = maxB
  val op< = ltB
  val op<= = leB
  val op> = gtB
  val op>= = geB
  val op div = divB
  val op mod = modB
  val quot = quotB
  val rem = remB
end
