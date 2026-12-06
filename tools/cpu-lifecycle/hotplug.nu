# Keep the same VM connected across the boot, hot-add and hot-remove samples.
let dir = $env.HELIOS_ARGS.0
for phase in 1..3 {
    loop {
        if (open --local --raw $"($dir)/request" | str trim | into int) == $phase { break }
        sleep 100ms
    }
    let sets = (run-external --grants ["dir:/:rx"] /bin/cpu list | str trim)
    $"($sets)\n" | save --local --append $"($dir)/answers"
}
