# Run by the guest's /bin/nu for tools/cpu-lifecycle/network.sh, which reads
# what it prints.
#
# The target is the highest possible processor, as in guest.nu. The
# network service drains one queue pair per processor, so taking the
# target offline hands its pair off and the device's live count falls by
# one, and bringing it back takes the pair up again.
let params = (open /host/params.json)
let host = ($params.host | into string)
let port = ($params.port | into string)
let bytes = ($params.bytes | into string)
let cycles = ($params.cycles | into int)

let sets_line = (^cpu list | str trim)
print $"sets:before ($sets_line)"
let words = ($sets_line | split row " ")
let possible = ($words.1 | into int)
let bootstrap = ($words.3 | into int)
let target = ($possible - 1)
print $"target ($target)"

# Run the 16 GiB download concurrently with the offline/online cycles via
# async `par-each`: the cycles begin only once the host peer writes
# `/host/transfer-begun`.
[
    {
        with-grants ["dir:/:rx", "net"] {
            let res = (^/host/tcp-throughput.wasm $host $port $bytes | complete)
            if not ($res.stdout | is-empty) { print -n $res.stdout }
            if not ($res.stderr | is-empty) { print -n $res.stderr }
            if $res.exit_code != 0 { print $"status:transfer ($res.exit_code)" }
        }
    }
    {
        mut begun = false
        for _ in 1..600 {
            let ok = (try { open --raw /host/transfer-begun | ignore; true } catch { false })
            if $ok {
                $begun = true
                break
            }
            sleep 50ms
        }
        if not $begun {
            print "status:transfer-begun-timeout"
        } else {
            print "transfer:begun"

            # Processor transitions require explicit `machine:control` authority.
            with-grants ["dir:/:rx", "machine:control"] {
                # An offline is refused while the interface is still bringing itself
                # up (its queue pair cannot be handed off yet), so the first offline
                # waits for the network.
                mut first_ok = false
                for _ in 1..200 {
                    let first = (^cpu offline ($target | into string) | complete)
                    if not ($first.stdout | is-empty) { print -n $first.stdout }
                    if not ($first.stderr | is-empty) { print -n $first.stderr }
                    if $first.exit_code == 0 {
                        $first_ok = true
                        break
                    }
                    sleep 20ms
                }
                if not $first_ok {
                    print "status:first-offline-refused"
                }

                for cycle in 1..$cycles {
                    let off_sets = (^cpu list | str trim)
                    print $"sets:offline ($off_sets)"

                    let on = (^cpu online ($target | into string) | complete)
                    if not ($on.stdout | is-empty) { print -n $on.stdout }
                    if not ($on.stderr | is-empty) { print -n $on.stderr }
                    if $on.exit_code != 0 { print $"status:cycle-online ($on.exit_code)" }

                    let on_sets = (^cpu list | str trim)
                    print $"sets:online ($on_sets)"

                    if $cycle < $cycles {
                        let off = (^cpu offline ($target | into string) | complete)
                        if not ($off.stdout | is-empty) { print -n $off.stdout }
                        if not ($off.stderr | is-empty) { print -n $off.stderr }
                        if $off.exit_code != 0 { print $"status:cycle-offline ($off.exit_code)" }
                    }
                }
            }
            print "cycles:done"
        }
    }
] | par-each { |task| do $task } | ignore

let after_line = (^cpu list | str trim)
print $"sets:after ($after_line)"
print "after:ok"
