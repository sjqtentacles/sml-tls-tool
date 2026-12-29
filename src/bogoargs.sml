structure BogoArgs :> BOGO_ARGS =
struct
  exception BadArg of string

  datatype role = Client | Server

  type args = {
    role : role,
    port : int,
    minVersion : Word16.word option,
    maxVersion : Word16.word option,
    expectHandshakeSuccess : bool,
    expectMsg : string option,
    rest : string list
  }

  val defaultArgs = {
    role = Client,
    port = 0,
    minVersion = NONE,
    maxVersion = NONE,
    expectHandshakeSuccess = false,
    expectMsg = NONE,
    rest = []
  }

  fun setRole a r = {role = r, port = #port a, minVersion = #minVersion a,
                     maxVersion = #maxVersion a,
                     expectHandshakeSuccess = #expectHandshakeSuccess a,
                     expectMsg = #expectMsg a, rest = #rest a}
  fun setPort a p = {role = #role a, port = p, minVersion = #minVersion a,
                     maxVersion = #maxVersion a,
                     expectHandshakeSuccess = #expectHandshakeSuccess a,
                     expectMsg = #expectMsg a, rest = #rest a}
  fun setMin a v = {role = #role a, port = #port a, minVersion = SOME v,
                    maxVersion = #maxVersion a,
                    expectHandshakeSuccess = #expectHandshakeSuccess a,
                    expectMsg = #expectMsg a, rest = #rest a}
  fun setMax a v = {role = #role a, port = #port a, minVersion = #minVersion a,
                    maxVersion = SOME v,
                    expectHandshakeSuccess = #expectHandshakeSuccess a,
                    expectMsg = #expectMsg a, rest = #rest a}
  fun setHS a = {role = #role a, port = #port a, minVersion = #minVersion a,
                 maxVersion = #maxVersion a,
                 expectHandshakeSuccess = true,
                 expectMsg = #expectMsg a, rest = #rest a}
  fun setMsg a m = {role = #role a, port = #port a, minVersion = #minVersion a,
                    maxVersion = #maxVersion a,
                    expectHandshakeSuccess = #expectHandshakeSuccess a,
                    expectMsg = SOME m, rest = #rest a}
  fun pushRest a s = {role = #role a, port = #port a, minVersion = #minVersion a,
                      maxVersion = #maxVersion a,
                      expectHandshakeSuccess = #expectHandshakeSuccess a,
                      expectMsg = #expectMsg a, rest = s :: #rest a}

  (* Map BoGo version strings to the TLS version word. BoGo uses "TLS1",
     "TLS1.1", "TLS1.2", "TLS1.3". Explicit Word16.word: an unannotated 0wx
     literal defaults to the platform Word (32-bit MLton / 63-bit Poly/ML),
     which would silently mistype this against BOGO_ARGS's signature. *)
  fun parseVersion "TLS1.3" = (0wx0304 : Word16.word)
    | parseVersion "TLS1.2" = 0wx0303
    | parseVersion "TLS1.1" = 0wx0302
    | parseVersion "TLS1"   = 0wx0301
    | parseVersion v        = raise BadArg ("unknown version: " ^ v)

  (* Read as an IntInf: Int.fromString raises Overflow on a long number under
     MLton (32-bit int) but not under Poly/ML (63-bit). *)
  fun parsePort s =
    if s = "" orelse not (CharVector.all Char.isDigit s) then NONE
    else case IntInf.fromString s of
             SOME n => if n <= 65535 then SOME (IntInf.toInt n) else NONE
           | NONE => NONE

  fun parseArgs args =
    let
      (* These get here only when no value follows them. *)
      val valued = ["-port", "-min-version", "-max-version", "-expect-msg"]
      fun go [] a = a
        | go ("-server" :: rest) a = go rest (setRole a Server)
        | go ("-client" :: rest) a = go rest (setRole a Client)
        | go ("-port" :: p :: rest) a =
            (case parsePort p of
                 SOME n => go rest (setPort a n)
               | NONE => raise BadArg ("bad -port: " ^ p))
        | go ("-min-version" :: v :: rest) a =
            go rest (setMin a (parseVersion v))
        | go ("-max-version" :: v :: rest) a =
            go rest (setMax a (parseVersion v))
        | go ("-expect-handshake-success" :: rest) a = go rest (setHS a)
        | go ("-expect-msg" :: v :: rest) a = go rest (setMsg a v)
        | go (flag :: rest) a =
            if List.null rest andalso List.exists (fn f => f = flag) valued
            then raise BadArg ("missing value for " ^ flag)
            else go rest (pushRest a flag)  (* unknown: stash *)
    in go args defaultArgs end

  fun unsupported (a : args) =
    let
      fun drop ("-shim-id" :: _ :: more) = drop more
        | drop (s :: more) = s :: drop more
        | drop [] = []
    in drop (List.rev (#rest a)) end

  fun shimIdPreamble (a : args) =
    let
      (* `rest` is reversed, so the value comes before its flag. *)
      fun find (v :: "-shim-id" :: _) = SOME v
        | find (_ :: more) = find more
        | find [] = NONE
      fun littleEndian (0, _) = []
        | littleEndian (k, n) =
            Char.chr (IntInf.toInt (n mod 256)) :: littleEndian (k - 1, n div 256)
      fun bad v = raise BadArg ("bad -shim-id: " ^ v)
    in
      case find (#rest a) of
          NONE => ""
        | SOME v =>
            if v = "" orelse not (CharVector.all Char.isDigit v) then bad v
            else case IntInf.fromString v of
                     SOME n => if n < IntInf.pow (2, 64)
                               then String.implode (littleEndian (8, n)) else bad v
                   | NONE => bad v
    end
end
