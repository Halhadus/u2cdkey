# PIN policy

U2CDKey uses the standard CTAP PIN. It is checked when the client or the authenticator's UV policy requires it. There is no separate power-on password or boot unlock.

The default minimum is four Unicode code points. A PIN must fit in 63 UTF-8 bytes. Eight incorrect entries block PIN verification; three consecutive failures require a power cycle before another attempt. A correct PIN restores the retry count. Clients normalize PINs to NFC before encryption.

## Configuration

```sh
./u2cdkey pin policy
./u2cdkey pin policy --min-length 8 --complexity --rp-id accounts.example --write
```

Policy changes use `authenticatorConfig` and its standard PIN authorization. The minimum length can only increase. Enabling complexity with an existing PIN forces a PIN change. Complexity remains enabled until an authenticator reset.

The optional complexity rule rejects a single repeated Unicode code point and strictly ascending or descending code-point sequences. For example, `11111111`, `12345678` and `87654321` are rejected. This is a pattern check, not a dictionary or compromised-password service. Complexity is disabled by default.

The configured RP list controls disclosure of the `minPinLength` and `pinComplexityPolicy` extensions. An RP outside that list receives neither value. Up to eight RP IDs can be configured.

```sh
./u2cdkey pin change
```

Changing the PIN rotates both persistent PIN tokens. Normal tokens expire according to their permissions and lifetime. A PIN change does not delete credentials or change the encrypted device identifier.

## Reset

An authenticator reset deletes FIDO credentials and the PIN, restores the default policy and creates new device/store identity material. It does not change firmware, update authorization counters or the owner signing authority. User presence is automatic on this receiver, including reset.

The destructive policy suite is intended for a test authenticator:

```sh
./u2cdkey test policy --allow-reset --output workspace/reports/policy.json
```

It tests force-change, weak-pattern rejection, policy persistence until reset, RP disclosure and identity rotation, then leaves the PIN unset. See [testing](testing.md) for the other suites.
