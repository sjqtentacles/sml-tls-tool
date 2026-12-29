(* recordframer.sig

   Pure splitting of a TCP byte stream into whole TLS records. TCP keeps no
   message boundaries, so one receive may hold part of a record or several of
   them. The framer keeps the unfinished tail between receives. *)

signature RECORD_FRAMER =
sig
  (* Raised when a header announces a body over 16640 octets, the largest a
     protected TLS 1.3 record may have (RFC 8446 5.2). *)
  exception Framer of string

  type t
  val empty : t

  (* Add received bytes. Returns the records that are now complete, header
     included, in order, and the framer to use for the next receive. *)
  val feed : t * string -> string list * t
end
