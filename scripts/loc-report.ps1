# Reproducible Phase 0 code-size breakdown (shared engine vs per-binding adapters vs glue/harness/tests)
$groups = [ordered]@{
    "Shared Semantic Core & Engine (contract, tls, auth, storage, engine)" = @(
        "src\contract.rs", "src\tls.rs", "src\auth.rs", "src\storage.rs", "src\engine.rs", "src\lib.rs"
    )
    "Binding: Native QUIC WSP (wsp-lab/0)" = @("src\bindings\quic.rs")
    "Binding: Secure WebSocket (wss-json)" = @("src\bindings\ws.rs")
    "Binding: Verified HTTP/3 + SSE (h3-sse)" = @("src\bindings\h3.rs")
    "Shared Binding Helper" = @("src\bindings\mod.rs")
    "App / Local Dev Dashboard Bridge & CLI" = @("src\dashboard.rs", "src\main.rs")
    "Benchmark Shaper & Harness" = @("src\bench\mod.rs", "src\bench\shaper.rs", "src\bench\runner.rs")
    "Fault & Correctness Tests" = @("tests\fault_tests.rs")
    "Independent TypeScript Codec & SDK" = @("sdk\ts\wsp-codec.mjs", "sdk\ts\wsp-codec.d.ts", "sdk\ts\test-codec.mjs")
    "Chromium MV3 Developer Prototype" = @(
        "chromium-prototype\manifest.json",
        "chromium-prototype\devtools.html", "chromium-prototype\devtools.js",
        "chromium-prototype\panel.html", "chromium-prototype\panel.js",
        "chromium-prototype\popup.html", "chromium-prototype\popup.js"
    )
}

Write-Output "| Category | Files | Non-Empty Lines | Total Lines |"
Write-Output "| --- | ---: | ---: | ---: |"
foreach ($kv in $groups.GetEnumerator()) {
    $fileCount = 0
    $nonEmpty = 0
    $total = 0
    foreach ($f in $kv.Value) {
        if (Test-Path $f) {
            $fileCount++
            $lines = Get-Content $f
            $total += $lines.Count
            $nonEmpty += ($lines | Where-Object { $_.Trim() -ne "" }).Count
        }
    }
    Write-Output "| $($kv.Key) | $fileCount | $nonEmpty | $total |"
}
