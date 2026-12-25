## Opening and unlocking

[`luks::open`] reads the header of a [`BlockSource`](atlas_fs_core::io::block::BlockSource)
and returns a [`luks::Luks`] that is waiting for its password. Nothing is
decrypted yet. Before unlocking you can ask for the version, the payload cipher
and the byte offset of the payload.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source: Arc<dyn BlockSource> = Arc::new(FileSource::open(Path::new("volume.img"))?);
let volume = atlas_luks::luks::open(source)?;
println!("LUKS{} with {}", volume.version(), volume.cipher());

let payload = volume.unlock_source("password")?;
println!("{} bytes of decrypted payload", payload.len());
# Ok(())
# }
```

[`Luks::unlock_source`](luks::Luks::unlock_source) returns the decrypted payload
as a block source. Sectors are decrypted as they are read, so you can pass it
straight to a filesystem reader.

### Errors

- A password that no keyslot accepts is `Error::WrongPassword`.
- When no keyslot could be tried at all, you get the reason the first one was
  skipped, for example `Error::Unsupported` for a key derivation that costs
  more than the limits allow.
- A damaged header is `Error::Corrupt`, and a cipher or feature the crate does
  not have is `Error::Unsupported`. Both come from [`luks::open`].

### Recognising a volume

[`luks::is_luks`] checks the first eight bytes of a source for the LUKS
signature and a version of 1 or 2.

### One locked volume

[`luks::mount`] is for callers that handle several kinds of containers the same
way. It returns a list with one `ContainerVolume` in the locked state. Its
`unlock` method decrypts the payload and passes it to a [`luks::Mounter`] that
you supply, because this crate reads no filesystem itself. A header that cannot
be used gives a volume in the failed state. A read error is returned as an error.

## Formats, ciphers and key derivation

### Versions

**LUKS1** has a 592-byte header with eight keyslots. The payload is everything
from the payload offset to the end of the source, in 512-byte sectors.

**LUKS2** has a binary header and a JSON area, stored twice. A checksum covers
both. When one copy is damaged, the other is used. The crate reads:

- one data segment of type `crypt`,
- sector sizes of 512, 1024, 2048 and 4096 bytes,
- keyslots of type `luks2`, tried in priority order,
- digests of type `pbkdf2`.

Keyslots of other types, and keyslots with no digest, are skipped.

### Ciphers

Only AES is supported:

| Cipher | Key sizes |
|---|---|
| `aes-xts-plain`, `aes-xts-plain64` | 256, 384 or 512 bits |
| `aes-cbc-plain`, `aes-cbc-plain64`, `aes-cbc-essiv:sha256` | 128, 192 or 256 bits |

Serpent, Twofish and other ciphers are refused.

### Hashes and key derivation

PBKDF2 works with SHA-1, SHA-256, SHA-384, SHA-512 and RIPEMD-160. LUKS2
keyslots may also use Argon2i or Argon2id.

## Writing

Open the volume with [`luks::open_writable`] and unlock it with
[`Luks::unlock_target`](luks::Luks::unlock_target). The result is a
[`BlockTarget`](atlas_fs_core::io::block::BlockTarget) over the decrypted
payload: what you write is encrypted on the way to the disk. A filesystem writer
can work through it unchanged.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockTarget;
use atlas_fs_core::io::file::FileTarget;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let target: Arc<dyn BlockTarget> = Arc::new(FileTarget::open(Path::new("volume.img"))?);
let volume = atlas_luks::luks::open_writable(target)?;
if let Some(reason) = volume.write_refusal() {
    println!("read only: {reason}");
    return Ok(());
}

let payload = volume.unlock_target("password")?;
payload.write_at(0, &[0u8; 512])?; // overwrites the start of the payload
payload.flush()?;
# Ok(())
# }
```

### What is written

- Only the payload range is written. The header and the keyslots never are.
- Opening and unlocking write nothing.
- A write that covers part of a sector reads and decrypts that sector first,
  then writes it back whole.
- Nothing is cached. [`flush`](atlas_fs_core::io::block::BlockTarget::flush)
  flushes the target underneath.
- Allow one writer at a time. Two threads writing into the same sector could
  lose one of the writes.

### When writing is refused

`unlock_target` fails with `Error::ReadOnly` when the volume was opened with
[`luks::open`], or when [`Luks::write_refusal`](luks::Luks::write_refusal) gives
a reason. That is the case when the payload starts inside the header or the
keyslot area, where a write could destroy the keys.

The crate changes no passwords or keyslots, and it does not create LUKS volumes.
Use `cryptsetup` for that.

## Limits and safety

### Not supported

- Detached headers: there is no way to pass a header and its data separately.
- Volumes with integrity protection (dm-integrity).
- Volumes with a re-encryption in progress, or with other requirements the
  header lists.
- Key files that are not text. The password is a `&str`.
- Tokens, such as TPM or FIDO2 unlocking.

### Work limits

A header says how much work an unlock costs, so a hostile one could ask for
hours of CPU time or all of memory. [`luks::Limits`] caps this. A keyslot that
asks for more is skipped. The defaults are:

| Limit | Default |
|---|---|
| PBKDF2 iterations, one derivation | 20,000,000 |
| PBKDF2 iterations, one unlock | 160,000,000 |
| Argon2 memory | 2 GiB |
| Argon2 passes | 100 |
| Argon2 lanes | 64 |
| Argon2 memory times passes, one unlock | 16 passes over 2 GiB |

Use [`luks::open_with_limits`] or [`luks::open_writable_with_limits`] to change
them.

### Secrets

The password, derived keys, keyslot material and the volume key are held in
`Zeroizing` buffers and wiped when dropped. Nothing prints or logs them.

### How it is tested

The reader is tested against images made by `cryptsetup`. Writes are tested on
generated images, including interrupted writes. See the capability table in the
README.
