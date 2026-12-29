# Sourced by the run.sh scripts beside it.
#
# download <url> <file>: over https only, and from the start again when the connection breaks, cannot be made
# within 20 seconds, or brings less than 10 kB a second for half a minute. A download that hangs would otherwise
# hold the test machine until the job's own time limit. Whoever calls it checks the file against its pinned hash.
download() {
  curl -fsSL --proto '=https' --retry 5 --retry-all-errors --connect-timeout 20 --speed-limit 10000 --speed-time 30 \
    -o "$2" "$1"
}
