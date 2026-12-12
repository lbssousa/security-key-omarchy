#!/bin/bash
# omarchy-security-key-pam, under fakeroot (EUID 0, no pkexec), against a fake
# /etc/pam.d. Each test runs in a subshell with a fresh $T.
set -uo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
pass=0 failed=0

fail() { echo "    $*" >&2; exit 1; }
assert_eq() { [[ $1 == "$2" ]] || fail "expected [$2], got [$1]"; }

helper() { SECURITY_KEY_PAM_ROOT=$T fakeroot -- "$REPO/bin/omarchy-security-key-pam" "$1"; }
pam() { echo "$T/etc/pam.d/$1"; }

# What Omarchy's FIDO2 setup (omarchy-security-fido2) writes, below other modules.
setup() {
  mkdir -p "$T/etc/pam.d"
  cat >"$(pam sudo)" <<'EOF'
#%PAM-1.0
auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/true
auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2
auth		include		system-auth
account		include		system-auth
EOF
  cat >"$(pam polkit-1)" <<'EOF'
auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 pinverification=0
auth      include system-auth
EOF
  chmod 644 "$(pam sudo)" "$(pam polkit-1)"
}

test_pin_on_sets_both() {
  setup
  helper pin-on >/dev/null || fail "pin-on failed"
  assert_eq "$(sed -n 3p "$(pam sudo)")" "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 pinverification=1 userpresence=1"
  assert_eq "$(sed -n 1p "$(pam polkit-1)")" "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 pinverification=1 userpresence=1"
  assert_eq "$(stat -c %a "$(pam sudo)")" 644
}

test_other_lines_stay() {
  setup
  cp "$(pam sudo)" "$T/before"
  helper pin-on >/dev/null
  assert_eq "$(diff "$T/before" "$(pam sudo)" | grep -c '^[<>]')" 2
  assert_eq "$(sed -n 2p "$(pam sudo)")" "auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/true"
  assert_eq "$(sed -n 4p "$(pam sudo)")" $'auth\t\tinclude\t\tsystem-auth'
}

test_pin_off_drops_the_option() {
  setup
  helper pin-on >/dev/null
  helper pin-off >/dev/null || fail "pin-off failed"
  assert_eq "$(sed -n 3p "$(pam sudo)")" "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 userpresence=1"
  assert_eq "$(sed -n 1p "$(pam polkit-1)")" "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 userpresence=1"
}

test_round_trip_is_stable() {
  setup
  helper pin-on >/dev/null
  cp "$(pam sudo)" "$T/on"
  helper pin-off >/dev/null
  helper pin-on >/dev/null
  helper pin-on >/dev/null
  cmp -s "$T/on" "$(pam sudo)" || fail "pin-on twice changed the file"
}

test_comments_and_other_modules_left_alone() {
  mkdir -p "$T/etc/pam.d"
  printf '%s\n' "#auth sufficient pam_u2f.so cue" "auth sufficient pam_u2f.so" "auth required pam_unix.so" >"$(pam sudo)"
  helper pin-on >/dev/null || fail "pin-on failed"
  assert_eq "$(cat "$(pam sudo)")" $'#auth sufficient pam_u2f.so cue\nauth sufficient pam_u2f.so pinverification=1 userpresence=1\nauth required pam_unix.so'
}

test_only_polkit() {
  mkdir -p "$T/etc/pam.d"
  echo "auth include system-auth" >"$(pam sudo)"
  echo "auth sufficient pam_u2f.so cue" >"$(pam polkit-1)"
  helper pin-on >/dev/null || fail "pin-on failed"
  assert_eq "$(cat "$(pam sudo)")" "auth include system-auth"
  assert_eq "$(cat "$(pam polkit-1)")" "auth sufficient pam_u2f.so cue pinverification=1 userpresence=1"
}

test_refuses_without_pam_u2f() {
  mkdir -p "$T/etc/pam.d"
  echo "auth include system-auth" >"$(pam sudo)"
  out=$(helper pin-on 2>&1) && fail "accepted a PAM without pam_u2f"
  [[ $out == *"Neither sudo nor polkit"* ]] || fail "unexpected error: $out"
  assert_eq "$(cat "$(pam sudo)")" "auth include system-auth"
}

test_refuses_a_bracketed_control() {
  mkdir -p "$T/etc/pam.d"
  echo "auth [success=done default=ignore] pam_u2f.so cue" >"$(pam sudo)"
  helper pin-on 2>/dev/null && fail "changed a bracketed control"
  assert_eq "$(cat "$(pam sudo)")" "auth [success=done default=ignore] pam_u2f.so cue"
  assert_eq "$(find "$T/etc/pam.d" -name '*.new.*' | wc -l)" 0
}

test_a_bad_second_file_changes_neither() {
  setup
  echo "auth [success=done default=ignore] pam_u2f.so cue" >"$(pam polkit-1)"
  cp "$(pam sudo)" "$T/sudo-before"
  helper pin-on 2>/dev/null && fail "accepted a polkit line it can't change"
  cmp -s "$T/sudo-before" "$(pam sudo)" || fail "sudo changed although polkit was refused"
  assert_eq "$(find "$T/etc/pam.d" -name '*.new.*' -o -name '*.old.*' | wc -l)" 0
}

# A valid entry whose module is on a later line: both files stay, whichever one
# has it, and nothing claims success.
test_refuses_a_continued_entry() {
  local service entry
  for service in sudo polkit-1; do
    for entry in $'auth sufficient \\\n  pam_u2f.so cue' \
      $'auth \\\n sufficient \\  \n pam_u2f.so cue # key' \
      $'auth sufficient pam_u2f.so \\\n  cue' \
      $'-AUTH sufficient \\\n pam_u2f.so \\'; do
      setup
      printf '%s\n' "$entry" "auth include system-auth" >"$(pam "$service")"
      cp "$(pam sudo)" "$T/sudo-before"
      cp "$(pam polkit-1)" "$T/polkit-before"
      out=$(helper pin-on 2>&1) && fail "accepted in $service: $entry"
      [[ $out == *"/$service has a pam_u2f.so line"* ]] || fail "unexpected error: $out"
      cmp -s "$T/sudo-before" "$(pam sudo)" || fail "sudo changed"
      cmp -s "$T/polkit-before" "$(pam polkit-1)" || fail "polkit-1 changed"
      [[ ! -e $(journal) ]] || fail "left the journal"
    done
  done
}

# Continued entries of other modules, and a backslash after a "#", which
# Linux-PAM doesn't take as a continuation.
test_other_continued_entries_stay() {
  mkdir -p "$T/etc/pam.d"
  printf '%s\n' 'auth required \' '  pam_env.so' '# a note \' 'auth sufficient pam_u2f.so cue # key \' 'auth include system-auth' >"$(pam sudo)"
  helper pin-on >/dev/null || fail "pin-on failed"
  assert_eq "$(cat "$(pam sudo)")" "$(printf '%s\n' 'auth required \' '  pam_env.so' '# a note \' 'auth sufficient pam_u2f.so cue pinverification=1 userpresence=1 # key \' 'auth include system-auth')"
}

test_reports_only_the_services_changed() {
  setup
  assert_eq "$(helper pin-on)" "Set for sudo and polkit: the key's PIN and a touch."
  echo "auth include system-auth" >"$(pam sudo)"
  assert_eq "$(helper pin-off)" "Set for polkit: a touch of the key alone."
}

# mv fails when it would replace polkit-1, after sudo's was replaced.
test_a_failed_second_replace_puts_the_first_back() {
  setup
  cp "$(pam sudo)" "$T/sudo-before"
  cp "$(pam polkit-1)" "$T/polkit-before"
  mkdir -p "$T/bin"
  # shellcheck disable=SC2016 # the stub's own code, expanded when it runs
  printf '%s\n' '#!/bin/bash' '[[ ${!#} == */polkit-1 ]] && exit 1' 'exec /usr/bin/mv "$@"' >"$T/bin/mv"
  chmod +x "$T/bin/mv"
  out=$(PATH=$T/bin:$PATH helper pin-on 2>&1) && fail "reported success"
  [[ $out == *"Could not replace"*"polkit-1"* ]] || fail "unexpected error: $out"
  cmp -s "$T/sudo-before" "$(pam sudo)" || fail "sudo was left changed"
  cmp -s "$T/polkit-before" "$(pam polkit-1)" || fail "polkit-1 changed"
  assert_eq "$(stat -c %a "$(pam sudo)")" 644
  assert_eq "$(find "$T/etc/pam.d" -name '*.new.*' -o -name '*.old.*' | wc -l)" 0
}

# A stub for <command> that runs <code> first, then the real one.
stub() {
  mkdir -p "$T/bin"
  printf '#!/bin/bash\n%s\nexec /usr/bin/%s "$@"\n' "$2" "$1" >"$T/bin/$1"
  chmod +x "$T/bin/$1"
}
journal() { echo "$T/var/lib/omarchy-security-key-pam/journal"; }

# Linux-PAM stops reading a line at its first "#".
test_options_go_before_an_inline_comment() {
  mkdir -p "$T/etc/pam.d"
  echo "auth sufficient pam_u2f.so cue # added by setup" >"$(pam sudo)"
  echo "auth sufficient pam_unix.so # not pam_u2f.so" >"$(pam polkit-1)"
  helper pin-on >/dev/null || fail "pin-on failed"
  assert_eq "$(cat "$(pam sudo)")" "auth sufficient pam_u2f.so cue pinverification=1 userpresence=1 # added by setup"
  assert_eq "$(cat "$(pam polkit-1)")" "auth sufficient pam_unix.so # not pam_u2f.so"
  helper pin-off >/dev/null || fail "pin-off failed"
  assert_eq "$(cat "$(pam sudo)")" "auth sufficient pam_u2f.so cue userpresence=1 # added by setup"
}

test_options_in_a_comment_dont_count() {
  mkdir -p "$T/etc/pam.d"
  echo "auth sufficient pam_u2f.so cue # pinverification=1" >"$(pam sudo)"
  helper pin-off >/dev/null || fail "pin-off failed"
  assert_eq "$(cat "$(pam sudo)")" "auth sufficient pam_u2f.so cue userpresence=1 # pinverification=1"
}

# Someone else edits sudo after it was staged, before it is replaced.
test_a_file_changed_since_staging_is_not_overwritten() {
  setup
  stub sync "echo '# edited meanwhile' >>'$(pam sudo)'"
  cp "$(pam polkit-1)" "$T/polkit-before"
  out=$(PATH=$T/bin:$PATH helper pin-on 2>&1) && fail "reported success"
  [[ $out == *"changed while this was running"* ]] || fail "unexpected error: $out"
  [[ $(tail -n1 "$(pam sudo)") == "# edited meanwhile" ]] || fail "lost the other edit"
  grep -q pinverification=1 "$(pam sudo)" && fail "sudo was rewritten"
  cmp -s "$T/polkit-before" "$(pam polkit-1)" || fail "polkit-1 changed"
  [[ ! -e $(journal) ]] || fail "left the journal"
}

# The run is killed between replacing sudo and polkit-1; the next run puts
# sudo back before doing its own change.
test_an_interrupted_change_is_rolled_back_next_time() {
  setup
  cp "$(pam sudo)" "$T/sudo-before"
  cp "$(pam polkit-1)" "$T/polkit-before"
  # shellcheck disable=SC2016 # the stub's own code
  stub mv '[[ ${!#} == */polkit-1 ]] && kill -KILL $PPID && exit 1'
  PATH=$T/bin:$PATH helper pin-on >/dev/null 2>&1 && fail "survived the kill"
  [[ -d $(journal) ]] || fail "no journal after the interruption"
  grep -q pinverification=1 "$(pam sudo)" || fail "the test didn't interrupt after sudo"
  cmp -s "$T/polkit-before" "$(pam polkit-1)" || fail "polkit-1 changed"
  out=$(helper pin-off 2>&1) || fail "the next run failed: $out"
  [[ $out == *"earlier change"* ]] || fail "didn't say it rolled back: $out"
  assert_eq "$(sed -n 3p "$(pam sudo)")" "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 userpresence=1"
  assert_eq "$(sed -n 1p "$(pam polkit-1)")" "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 userpresence=1"
  [[ ! -e $(journal) ]] || fail "left the journal"
  assert_eq "$(find "$T/etc/pam.d" -name '*.new.*' | wc -l)" 0
}

# Rolling back leaves a file someone changed after it was replaced.
test_rollback_keeps_a_file_changed_since() {
  setup
  # shellcheck disable=SC2016 # the stub's own code
  stub mv '[[ ${!#} == */polkit-1 ]] && kill -KILL $PPID && exit 1'
  PATH=$T/bin:$PATH helper pin-on >/dev/null 2>&1
  echo "# edited after" >>"$(pam sudo)"
  helper pin-on >/dev/null 2>&1 || fail "the next run failed"
  [[ $(tail -n1 "$(pam sudo)") == "# edited after" ]] || fail "lost the later edit"
  grep -q pinverification=1 "$(pam polkit-1)" || fail "polkit-1 not changed"
}

# cmp failing says nothing about who changed the file: the original stays in
# the journal, nothing new is changed, and a later run can still roll back.
test_rollback_keeps_the_journal_when_it_cannot_compare() {
  setup
  cp "$(pam sudo)" "$T/sudo-before"
  # shellcheck disable=SC2016 # the stub's own code
  stub mv '[[ ${!#} == */polkit-1 ]] && kill -KILL $PPID && exit 1'
  PATH=$T/bin:$PATH helper pin-on >/dev/null 2>&1
  rm "$T/bin/mv"
  cp "$(pam sudo)" "$T/sudo-new"
  # shellcheck disable=SC2016 # the stub's own code
  stub cmp '[[ ${!#} == */etc/pam.d/sudo ]] && exit 2'
  out=$(PATH=$T/bin:$PATH helper pin-off 2>&1) && fail "reported success"
  [[ $out == *"Could not compare"*"can't be rolled back"* ]] || fail "unexpected error: $out"
  cmp -s "$T/sudo-before" "$(journal)/sudo.old" || fail "lost the original"
  cmp -s "$T/sudo-new" "$(pam sudo)" || fail "sudo changed"
  rm "$T/bin/cmp"
  helper pin-off >/dev/null 2>&1 || fail "the next run failed"
  assert_eq "$(sed -n 3p "$(pam sudo)")" "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2 userpresence=1"
  [[ ! -e $(journal) ]] || fail "left the journal"
}

test_rollback_keeps_the_journal_when_the_file_is_missing() {
  setup
  cp "$(pam sudo)" "$T/sudo-before"
  # shellcheck disable=SC2016 # the stub's own code
  stub mv '[[ ${!#} == */polkit-1 ]] && kill -KILL $PPID && exit 1'
  PATH=$T/bin:$PATH helper pin-on >/dev/null 2>&1
  rm "$(pam sudo)"
  helper pin-on >/dev/null 2>&1 && fail "reported success"
  cmp -s "$T/sudo-before" "$(journal)/sudo.old" || fail "lost the original"
}

test_success_leaves_no_copies() {
  setup
  helper pin-on >/dev/null || fail "pin-on failed"
  assert_eq "$(find "$T/etc/pam.d" -name '*.new.*' -o -name '*.old.*' | wc -l)" 0
}

test_refuses_symlinked_file() {
  mkdir -p "$T/etc/pam.d" "$T/elsewhere"
  echo "auth sufficient pam_u2f.so cue" >"$T/elsewhere/sudo"
  ln -s "$T/elsewhere/sudo" "$(pam sudo)"
  helper pin-on 2>/dev/null && fail "followed a symlink"
  assert_eq "$(cat "$T/elsewhere/sudo")" "auth sufficient pam_u2f.so cue"
}

test_needs_root() {
  setup
  SECURITY_KEY_PAM_ROOT=$T "$REPO/bin/omarchy-security-key-pam" pin-on 2>/dev/null && fail "ran without root"
  true
}

test_unknown_action() {
  out=$(helper pin 2>&1)
  assert_eq "$?" 2
  [[ $out == Usage:* ]] || fail "unexpected output: $out"
}

for t in $(declare -F | awk '{print $3}' | grep '^test_'); do
  if ( T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; export T; "$t" ); then
    echo "ok   $t"; pass=$((pass + 1))
  else
    echo "FAIL $t"; failed=$((failed + 1))
  fi
done
echo "# $(basename "$0"): $pass passed, $failed failed"
(( failed == 0 ))
