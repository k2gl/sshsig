# Checking release signatures with SSH keys

Maintain an `allowed_signers` file as trusted configuration outside the release
artifact being verified. For each release signer, list the approved identity,
public key and permitted namespace. Limit release keys to the namespace used by
your signing process.

An OpenSSH-compatible release signature can be checked with:

```bash
ssh-keygen -Y verify -f allowed_signers -I release@example.com \
  -n file -s release.tar.gz.sig < release.tar.gz
```

Use `SshsigVerifier::verify()` with the same original artifact bytes, signature,
`AllowedSigners` object, identity and namespace in PHP. To inspect a signature's
embedded key without authorizing it, use `checkNoValidate()`. Acceptance of a release
requires the authorization performed by `verify()`.

For key rotation, add a new signer entry from a trusted source, keeping any
previous key for the period required by your verification policy. Use
`valid-after` and `valid-before` options when restricting a signer's validity
window. Provide a trusted verification time when checking historical signatures.

See [usage](../README.md#usage) for the PHP signing and verification examples.
