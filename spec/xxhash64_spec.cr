require "./spec_helper"

private def xxh_sanity_buffer(len : Int32) : Bytes
  prime32 = 2654435761_u32
  buf = Bytes.new(len)
  byte_gen = prime32
  len.times do |i|
    buf[i] = (byte_gen >> 24).to_u8
    byte_gen = byte_gen &* byte_gen
  end
  buf
end

describe XXHash::XXHash64 do
  it "matches official XXH64 test vectors" do
    prime32 = 2654435761_u64

    XXHash.hash64(Bytes.empty).should eq(0xEF46DB3751D8E999_u64)
    XXHash.hash64("", 0_u64).should eq(0xEF46DB3751D8E999_u64)
    XXHash.hash64("", prime32).should eq(0xAC75FDA2929B17EF_u64)
    XXHash.hash64("a").should eq(0xD24EC4F1A98C6E5B_u64)
    XXHash.hash64("abc").should eq(0x44BC2CF5AD770999_u64)
    XXHash.hash64("The quick brown fox jumps over the lazy dog").should eq(0x0B242D361FDA71BC_u64)
    XXHash.hash64("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef!").should eq(0x2020B26DBC09CEE8_u64)

    XXHash::XXHash64.hash(Bytes.empty).should eq(0xEF46DB3751D8E999_u64)
    XXHash::XXHash64.hash("abc").should eq(0x44BC2CF5AD770999_u64)
  end

  it "matches Cyan4973 official sanity buffer vectors across short and multi-stripe lengths" do
    prime32 = 2654435761_u64
    buf = xxh_sanity_buffer(222)

    XXHash::XXHash64.hash(buf[0, 0], 0_u64).should eq(0xEF46DB3751D8E999_u64)
    XXHash::XXHash64.hash(buf[0, 0], prime32).should eq(0xAC75FDA2929B17EF_u64)
    XXHash::XXHash64.hash(buf[0, 1], 0_u64).should eq(0x4FCE394CC88952D8_u64)
    XXHash::XXHash64.hash(buf[0, 1], prime32).should eq(0x739840CB819FA723_u64)
    XXHash::XXHash64.hash(buf[0, 14], 0_u64).should eq(0xCFFA8DB881BC3A3D_u64)
    XXHash::XXHash64.hash(buf[0, 14], prime32).should eq(0x5B9611585EFCC9CB_u64)
    XXHash::XXHash64.hash(buf[0, 222], 0_u64).should eq(0x9DD507880DEBB03D_u64)
    XXHash::XXHash64.hash(buf[0, 222], prime32).should eq(0xDC515172B8EE0600_u64)
  end

  it "produces distinct hashes for all tail lengths (0..128) and matches direct module calls" do
    seen = Set(UInt64).new
    (0..128).each do |len|
      buf = Bytes.new(len) { |i| ((i * 13 + 5) & 0xFF).to_u8 }
      h1 = XXHash.hash64(buf)
      h2 = XXHash::XXHash64.hash(buf)
      h1.should eq(h2)
      seen.includes?(h1).should be_false
      seen << h1
    end
  end

  it "exercises every tail remainder (0..31) both below and above the 32-byte stripe threshold" do
    seeds = [0_u64, 2654435761_u64, 0x9E3779B185EBCA87_u64, UInt64::MAX]
    seeds.each do |seed|
      seen = Set(UInt64).new
      (0..96).each do |len|
        buf = Bytes.new(len) { |i| ((i * 7 + 1) & 0xFF).to_u8 }
        h = XXHash.hash64(buf, seed)
        seen.includes?(h).should be_false
        seen << h
      end
    end
  end

  it "matches byte-slice XXH64 in hash_u64 and XXHash.hash64(UInt64) across seeds" do
    values = [0_u64, 1_u64, 42_u64, 0x0123456789ABCDEF_u64, 0xFEDCBA9876543210_u64, UInt64::MAX]
    seeds = [0_u64, 2654435761_u64, 0x9E3779B185EBCA87_u64, 123456789_u64, UInt64::MAX]

    values.each do |val|
      io = IO::Memory.new(8)
      io.write_bytes(val, IO::ByteFormat::LittleEndian)
      slice = io.to_slice

      seeds.each do |seed|
        expected = XXHash.hash64(slice, seed)
        XXHash::XXHash64.hash_u64(val, seed).should eq(expected)
        XXHash.hash64(val, seed).should eq(expected)
      end
    end
  end

  it "exhibits good avalanche on single-bit input changes (multi-stripe)" do
    base = "algo-cr-xxhash-avalanche-multi-stripe-test-vector-64-bytes-long!".to_slice.dup
    h0 = XXHash.hash64(base)
    total_flipped = 0
    trials = 64

    trials.times do |bit|
      mut = base.dup
      mut[bit // 8] ^= (1_u8 << (bit % 8))
      h1 = XXHash.hash64(mut)
      total_flipped += (h0 ^ h1).popcount
    end

    avg_flipped = total_flipped.to_f64 / trials.to_f64
    avg_flipped.should be_close(32.0, 4.0)
  end

  it "exhibits good avalanche on single-bit input changes (short input < 32 bytes)" do
    base = "short-input-16b!".to_slice.dup
    h0 = XXHash.hash64(base)
    total_flipped = 0
    trials = 64

    trials.times do |bit|
      mut = base.dup
      mut[bit // 8] ^= (1_u8 << (bit % 8))
      h1 = XXHash.hash64(mut)
      total_flipped += (h0 ^ h1).popcount
    end

    avg_flipped = total_flipped.to_f64 / trials.to_f64
    avg_flipped.should be_close(32.0, 4.0)
  end

  it "exhibits good avalanche on single-bit seed and UInt64 input changes" do
    payload = "seed-avalanche-payload-for-xxhash64-verification".to_slice
    base_seed_hash = XXHash.hash64(payload, 0_u64)
    seed_flipped = 0
    u64_base = 0x123456789ABCDEF0_u64
    u64_base_hash = XXHash.hash64(u64_base)
    u64_flipped = 0

    64.times do |bit|
      mask = 1_u64 << bit
      seed_flipped += (base_seed_hash ^ XXHash.hash64(payload, mask)).popcount
      u64_flipped += (u64_base_hash ^ XXHash.hash64(u64_base ^ mask)).popcount
    end

    (seed_flipped.to_f64 / 64.0).should be_close(32.0, 4.0)
    (u64_flipped.to_f64 / 64.0).should be_close(32.0, 4.0)
  end
end
