# xxhash

Zero-dependency, pure-Crystal implementation of Yann Collet's **XXH64** (64-bit xxHash) non-cryptographic hash algorithm, with one-shot and streaming APIs producing outputs bit-for-bit identical to the reference C implementation.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  xxhash:
    github: algo-cr/xxhash
    version: ~> 1.0.0
```

Requires Crystal `>= 1.22.0` and has zero third-party dependencies.

## Usage

```crystal
require "xxhash"

# One-shot hashing (Bytes, String, UInt64)
XXHash.hash64("hello world")
XXHash.hash64("hello world".to_slice, seed: 42_u64)
XXHash.hash64(0x0123456789ABCDEF_u64)

# Direct XXHash64 module API
XXHash::XXHash64.hash("hello world")
XXHash::XXHash64.hash_u64(42_u64, seed: 123_u64)

# Streaming hasher (bit-for-bit identical to one-shot across arbitrary chunk splits)
hasher = XXHash.hasher64(seed: 0_u64) # or XXHash::Hasher64.new(seed: 0_u64)
hasher.update("hello ")
hasher.update("world")
digest = hasher.final # == XXHash.hash64("hello world")

# Reuse with reset
hasher.reset(seed: 99_u64)
hasher.update("another message")
other_digest = hasher.final
```

## Development

```bash
crystal tool format --check src spec bench
crystal spec
crystal spec -Dexecution_context
crystal build --release --no-debug -Dexecution_context bench/benchmark.cr -o /tmp/xxhash-bench
/tmp/xxhash-bench
/tmp/xxhash-bench --json
```

## License

MIT — see [LICENSE](LICENSE).
