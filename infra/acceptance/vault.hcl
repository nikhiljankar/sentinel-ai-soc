disable_mlock = true

storage "inmem" {}

listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "/tls/vault.pem"
  tls_key_file    = "/tls/vault.key"
  tls_min_version = "tls13"
}
