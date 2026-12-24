require "./xxhash/xxhash64"

# Zero-dependency, pure-Crystal implementation of Yann Collet's **XXH64**
# (64-bit xxHash) non-cryptographic hash algorithm with one-shot and streaming
# APIs producing outputs bit-for-bit identical to the reference C implementation.
#
# ```
# require "xxhash"
#
# digest = XXHash.hash64("hello world")
#
# hasher = XXHash.hasher64(seed: 0_u64)
# hasher.update("hello ").update("world")
# hasher.final == digest # => true
# ```
module XXHash
  # Current shard version.
  VERSION = "0.1.0"

  # Computes the 64-bit XXH64 hash of *bytes* with the given *seed*.
  @[AlwaysInline]
  def self.hash64(bytes : Bytes, seed : UInt64 = 0_u64) : UInt64
    XXHash64.hash(bytes, seed)
  end

  # Computes the 64-bit XXH64 hash of *value*'s UTF-8 bytes with the given *seed*.
  @[AlwaysInline]
  def self.hash64(value : String, seed : UInt64 = 0_u64) : UInt64
    XXHash64.hash(value, seed)
  end

  # Computes the 64-bit XXH64 hash of a single 64-bit unsigned integer (little-endian).
  @[AlwaysInline]
  def self.hash64(value : UInt64, seed : UInt64 = 0_u64) : UInt64
    XXHash64.hash_u64(value, seed)
  end

  # Creates a new streaming 64-bit XXH64 hasher initialized with *seed*.
  def self.hasher64(seed : UInt64 = 0_u64) : Hasher64
    Hasher64.new(seed)
  end
end
