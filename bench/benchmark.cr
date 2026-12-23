require "json"
require "../src/xxhash"

module BenchHarness
  record Result,
    name : String,
    iterations : Int32,
    min_ms : Float64,
    median_ms : Float64,
    p95_ms : Float64,
    ops_per_sec : Float64,
    throughput : Float64,
    unit : String

  def self.run(
    name : String,
    units_per_iter : Float64,
    unit : String,
    warmup : Int32 = 3,
    iterations : Int32 = 15,
    reps : Int32 = 1,
    &block : -> UInt64
  ) : Result
    sink = 0_u64
    warmup.times do
      reps.times { sink &+= yield }
    end

    samples = Array(Float64).new(iterations)
    iterations.times do
      t0 = Time.instant
      reps.times { sink &+= yield }
      elapsed_ms = (Time.instant - t0).total_milliseconds / reps.to_f64
      samples << elapsed_ms
    end

    raise "unreachable" if sink == 0xDEAD_BEEF_CAFE_BABE_u64 && samples.empty?

    sorted = samples.sort
    n = sorted.size
    min_ms = sorted.first
    median_ms = n.odd? ? sorted[n // 2] : (sorted[n // 2 - 1] + sorted[n // 2]) / 2.0
    p95_idx = Math.min(n - 1, ((0.95 * n).ceil.to_i - 1).clamp(0, n - 1))
    p95_ms = sorted[p95_idx]
    ops_per_sec = median_ms > 0.0 ? 1000.0 / median_ms : 0.0
    throughput = units_per_iter * ops_per_sec

    Result.new(name, iterations, min_ms, median_ms, p95_ms, ops_per_sec, throughput, unit)
  end

  private def self.round_ms(v : Float64) : Float64
    v < 0.1 ? v.round(6) : v.round(4)
  end

  def self.emit(shard : String, results : Array(Result), json_mode : Bool) : Nil
    if json_mode
      JSON.build(STDOUT) do |json|
        json.object do
          json.field "shard", shard
          json.field "benchmarks" do
            json.array do
              results.each do |r|
                json.object do
                  json.field "name", r.name
                  json.field "iterations", r.iterations
                  json.field "min_ms", round_ms(r.min_ms)
                  json.field "median_ms", round_ms(r.median_ms)
                  json.field "p95_ms", round_ms(r.p95_ms)
                  json.field "ops_per_sec", r.ops_per_sec.round(2)
                  json.field "throughput", r.throughput.round(3)
                  json.field "unit", r.unit
                end
              end
            end
          end
        end
      end
      STDOUT.puts
    else
      puts "=== #{shard} ==="
      printf "%-30s %5s %10s %10s %10s %12s %18s\n",
        "Benchmark", "Iters", "Min (ms)", "Med (ms)", "P95 (ms)", "Ops/s", "Throughput"
      puts "-" * 101
      results.each do |r|
        printf "%-30s %5d %10.4f %10.4f %10.4f %12.1f %12.2f %s\n",
          r.name, r.iterations, r.min_ms, r.median_ms, r.p95_ms, r.ops_per_sec, r.throughput, r.unit
      end
    end
  end
end

json_mode = ARGV.includes?("--json")
results = [] of BenchHarness::Result

buf_16b = Bytes.new(16) { |i| ((i * 31 + 7) & 0xFF).to_u8 }
buf_1k = Bytes.new(1_024) { |i| ((i * 29 + 5) & 0xFF).to_u8 }
buf_64k = Bytes.new(65_536) { |i| ((i * 31 + 7) & 0xFF).to_u8 }
buf_1m = Bytes.new(1_048_576) { |i| ((i * 17 + 3) & 0xFF).to_u8 }

# 1. One-shot XXHash.hash64 throughput (GB/s) across 16B, 1KB, 64KB, 1MB
results << BenchHarness.run("xxhash64_oneshot_16b", 16.0 / 1_000_000_000.0, "GB/s", reps: 200_000) do
  XXHash.hash64(buf_16b)
end

results << BenchHarness.run("xxhash64_oneshot_1k", 1_024.0 / 1_000_000_000.0, "GB/s", reps: 20_000) do
  XXHash.hash64(buf_1k)
end

results << BenchHarness.run("xxhash64_oneshot_64k", 65_536.0 / 1_000_000_000.0, "GB/s", reps: 500) do
  XXHash.hash64(buf_64k)
end

results << BenchHarness.run("xxhash64_oneshot_1m", 1_048_576.0 / 1_000_000_000.0, "GB/s", reps: 40) do
  XXHash.hash64(buf_1m)
end

# 2. Streaming XXHash::Hasher64 throughput (GB/s) across 16B, 1KB, 64KB, 1MB
hasher = XXHash::Hasher64.new

results << BenchHarness.run("xxhash64_stream_16b", 16.0 / 1_000_000_000.0, "GB/s", reps: 200_000) do
  hasher.reset
  hasher.update(buf_16b)
  hasher.final
end

chunks_1k = Array(Bytes).new(4) { |i| buf_1k[i * 256, 256] }
results << BenchHarness.run("xxhash64_stream_1k", 1_024.0 / 1_000_000_000.0, "GB/s", reps: 20_000) do
  hasher.reset
  chunks_1k.each { |c| hasher.update(c) }
  hasher.final
end

chunks_64k = Array(Bytes).new(16) { |i| buf_64k[i * 4_096, 4_096] }
results << BenchHarness.run("xxhash64_stream_64k", 65_536.0 / 1_000_000_000.0, "GB/s", reps: 500) do
  hasher.reset
  chunks_64k.each { |c| hasher.update(c) }
  hasher.final
end

chunks_1m = Array(Bytes).new(64) { |i| buf_1m[i * 16_384, 16_384] }
results << BenchHarness.run("xxhash64_stream_1m", 1_048_576.0 / 1_000_000_000.0, "GB/s", reps: 40) do
  hasher.reset
  chunks_1m.each { |c| hasher.update(c) }
  hasher.final
end

BenchHarness.emit("xxhash", results, json_mode)
