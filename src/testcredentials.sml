(* testcredentials.sml -- FOR TESTS ONLY; see testcredentials.sig. *)

structure TestCredentials :> TEST_CREDENTIALS =
struct
  fun der pem = #der (List.hd (Pem.decode pem))

  val certificateDer = der
    "-----BEGIN CERTIFICATE-----\n\
    \MIIDPDCCAiSgAwIBAgIBATANBgkqhkiG9w0BAQsFADA1MR8wHQYDVQQKDBZzbWwt\n\
    \dGxzLXRvb2wgdGVzdCBvbmx5MRIwEAYDVQQDDAlsb2NhbGhvc3QwIBcNMjYxMjI5\n\
    \MjM0NzE3WhgPMjEyNjEyMDUyMzQ3MTdaMDUxHzAdBgNVBAoMFnNtbC10bHMtdG9v\n\
    \bCB0ZXN0IG9ubHkxEjAQBgNVBAMMCWxvY2FsaG9zdDCCASIwDQYJKoZIhvcNAQEB\n\
    \BQADggEPADCCAQoCggEBAN63wmCROpM/a8ylSfsdsPPnEzpMzglLS/qLvj6vtLGY\n\
    \bWjb8I55TvfZi3xdhNlNBfPHLHcpHmTRjmP+aYvI9JHjuP2q/DlaUH9xrMfq9ukU\n\
    \kyLCo97Xn8J3lCXWWEeclZED2L/LVX0CBj2IX0LYTuI2pn9oL1XqqjyTWMp9hwAk\n\
    \6J/HprMkjysMPyQGi87rISqOTXCJ41KxLef40h0WwV+MWKnER5aEOxOJf+vwYb+0\n\
    \K4YBOXQ7iLOdAXY4vQLeONaMYlGsrHU+BUiER73XIn8PajPjVrV36mxczCpSD5JU\n\
    \JuwYzrVkw1+8h4ew6Dz9r5YYooOaCtDBefbZaOX2u+8CAwEAAaNVMFMwHQYDVR0O\n\
    \BBYEFPBFxkFueg0eCTUHCWJiRvQjKRIVMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAM\n\
    \BgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOCAQEA\n\
    \Fg5xlcHEAf3pqPot41kp0lcYa6+bNH1Fy8zIC4AjO56u/k240bCJCIeQ0byek70s\n\
    \Wm56D77trKBusNBpKHkOck3CmrMIgKHS9ryOou0EYRSyFn/ALQecy3xwZDFCbLOL\n\
    \N5XRLZsOi33DZirv7UvIgzddJERvlAkObXvHGSW6laW991vBHK4R+AeNfR1SpzHT\n\
    \D00mEmp3fojHK5T8aAdKf5iYH8MAptmGAXI8pJqReStZneAtQUVEMM7SH+U1LEG6\n\
    \t5gSHcByxo+VZszC0MBxD6QkynaurlFgb7jm0mTunzI6IbeQf6b3bGPt2uTsrfTv\n\
    \MzYST3nFWGoC1H+YAefmsw==\n\
    \-----END CERTIFICATE-----\n"

  val privateKeyDer = der
    "-----BEGIN PRIVATE KEY-----\n\
    \MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDet8JgkTqTP2vM\n\
    \pUn7HbDz5xM6TM4JS0v6i74+r7SxmG1o2/COeU732Yt8XYTZTQXzxyx3KR5k0Y5j\n\
    \/mmLyPSR47j9qvw5WlB/cazH6vbpFJMiwqPe15/Cd5Ql1lhHnJWRA9i/y1V9AgY9\n\
    \iF9C2E7iNqZ/aC9V6qo8k1jKfYcAJOifx6azJI8rDD8kBovO6yEqjk1wieNSsS3n\n\
    \+NIdFsFfjFipxEeWhDsTiX/r8GG/tCuGATl0O4iznQF2OL0C3jjWjGJRrKx1PgVI\n\
    \hEe91yJ/D2oz41a1d+psXMwqUg+SVCbsGM61ZMNfvIeHsOg8/a+WGKKDmgrQwXn2\n\
    \2Wjl9rvvAgMBAAECggEAbW6aHgvN3bMAW0Xt82qz2yvzmSZK6Gsscnd+a1u3K7oL\n\
    \LEZBTSgS4ppsPJfQ4lrDrXP0h7pW+k+zKLPFlY8QiKx9ZXrBwsZ7HhuzO2nal0zq\n\
    \PN6pWSHWmF1cGDlZGBq6rM3YjuiwYSOBAHQE5pnVLLaQmbKN66fJrMjzjE8gabNO\n\
    \DiBF6u+pYLn6IF+bTqw8jYCfC/gURg4lME+p3daXsZ5BZRirrNdAtKn3yFC3c1H5\n\
    \3mItg688GeMsGWA6dyCfb6TrH6PHeOJDwk1Sy1X5R+X94GLj7X5y1tZ3u9fOiGSH\n\
    \813QOVPltl/5gUfR0EgykWT1pSvKavJU+S7F7rhdsQKBgQD5lkQJa++yZMqY1RHL\n\
    \tPU1dzy4xLkFEIBk4042YMNA1kHi8N3FEln/vaofG0rkPIkAJhRT47BUPnzCSokI\n\
    \9Ct398Tt+w5OCaiq7EsK+F0+doq0ODMCYfx4TdL0pOezyJOWEhCW8j6RU4iXuv7S\n\
    \KwiRhs+75yJJ1O6dtJ7H8kyjcQKBgQDkcMDfTgHNKWGlNWMfOGByt2RCPM1K8vZM\n\
    \r3vnrnEinzmjPqtpaxBIZdm+/uc23GhEZvj+TlGb+w1t6nlvMTRLDtVsoWN6j84w\n\
    \n149V69x0UexYZCtneUGuq5HpQcwISEmoR7Pkr++inNOgFBjfmoaG5xmE1X3RJlz\n\
    \VdTkdXLlXwKBgGkA4xbjpjBzXxj1a0s8kn0v8Qf7G6wZySqoxtrx0rOQcJ+9nk+u\n\
    \7NY/QTddECD9ptW9L4grnp+SuoIzQXvW3gLW5q8IlHgYcDGYv+mZnAEPdkNj8XHr\n\
    \L4CdnUb3qdNla1ITv48B03jon+rV7ScWm8A961+uWiqdvtXyi2qrcbrBAoGBAM+J\n\
    \cHBvWkud0MxbGFaAzX7rBfb3bjstSH6a3yK45KfjqGWaxffcAMsFXTGcO0soKsIa\n\
    \GxRO6u2ew7CcWP6f4TZfn541cT8j7ttVrjRkuUvaKhwI23wf+raGW1dTopgjQQ7r\n\
    \Siai1/ivp9ol0OLTMmnNs+U4o90lQZP64pM78MpZAoGAKQFEK0bWZHr4f6hW5OCa\n\
    \hKa4/k4CslBHSUHWlPSsBdcvHUFzc3ij3domXintusGIGRGOPNQ1xk5vX9CaHYNg\n\
    \qfEpMc+4sWCR02d6U9kqM6TMVeIDMjyh5Mga3P4b8346brN/Zp4IgQPr32OWkj3W\n\
    \59ozPlzUJRspCgTSDa1egzY=\n\
    \-----END PRIVATE KEY-----\n"
end
