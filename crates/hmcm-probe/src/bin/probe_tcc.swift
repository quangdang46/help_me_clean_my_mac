// Phase-0 probe (bead help_me_clean_my_mac-n5w):
// Compare NSURLVolumeAvailableCapacityForImportantUsage (purgeable-inclusive
// estimate) vs volumeAvailableCapacity vs volumeAvailableCapacityForOpportunisticUsage
// vs raw statfs f_bavail — the purgeable_est_bytes source for §6.1 / S6.1.
//
// Build: xcrun swiftc -O -o probe_tcc_swift probe_tcc.swift
// Run:   ./probe_tcc_swift [path]   (default "/")
import Foundation

let target = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "/"
let url = URL(fileURLWithPath: target)

func human(_ b: Int?) -> String {
    guard let b = b else { return "nil" }
    return String(format: "%.2f GiB (%lld bytes)", Double(b) / 1073741824.0, Int64(b))
}
func human64(_ b: Int64?) -> String {
    guard let b = b else { return "nil" }
    return String(format: "%.2f GiB (%lld bytes)", Double(b) / 1073741824.0, b)
}

print("=== NSURL volume keys for \(url.path) ===")
let keys: [URLResourceKey] = [
    .volumeTotalCapacityKey,
    .volumeAvailableCapacityKey,
    .volumeAvailableCapacityForImportantUsageKey,
    .volumeAvailableCapacityForOpportunisticUsageKey,
]
if let vals = try? url.resourceValues(forKeys: Set(keys)) {
    print("totalCapacity:               \(human(vals.volumeTotalCapacity))")
    print("availableCapacity:           \(human(vals.volumeAvailableCapacity))")
    print("importantUsage:              \(human64(vals.volumeAvailableCapacityForImportantUsage))")
    print("opportunisticUsage:          \(human64(vals.volumeAvailableCapacityForOpportunisticUsage))")
    if let imp = vals.volumeAvailableCapacityForImportantUsage,
       let av = vals.volumeAvailableCapacity {
        print("purgeable_est (imp - avail): \(human64(imp - Int64(av)))")
    }
} else {
    print("resourceValues failed")
}

print("=== statfs via FileManager ===")
if let attrs = try? FileManager.default.attributesOfFileSystem(forPath: target),
   let total = attrs[.systemSize] as? Int64,
   let free = attrs[.systemFreeSize] as? Int64 {
    print("systemSize:  \(human64(total))")
    print("systemFree:  \(human64(free))")
}

// second sample to check cache/cost
let t0 = Date()
_ = try? url.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
let t1 = Date()
_ = try? url.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
let t2 = Date()
print(String(format: "timing: importantUsage call1=%.1fms call2=%.1fms",
             t1.timeIntervalSince(t0) * 1000, t2.timeIntervalSince(t1) * 1000))
