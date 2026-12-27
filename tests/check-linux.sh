#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

for script in scripts/*.sh; do
  "$BASH" -n "$script"
  if [[ -n "${PYTHON:-}" || "$OSTYPE" == linux* ]]; then
    "${PYTHON:-python3}" - "$script" <<'PY'
import json, pathlib, subprocess, sys, tempfile
source = pathlib.Path(sys.argv[1]).read_text(encoding="utf8")
body = source.split('f="$d/99-cpx2.json"', 1)[1]
merge = body.split("python3 -c '", 1)[1].split("' \"$f\"", 1)[0]
template = body.split("<<'CPX2CHR'\n", 1)[1].split("\nCPX2CHR\n", 1)[0]
with tempfile.TemporaryDirectory() as directory:
    policy = pathlib.Path(directory) / "99-cpx2.json"
    def run(mode):
        return subprocess.run([sys.executable, "-c", merge, str(policy), mode],
                              input=template, capture_output=True, text=True)
    assert "DefaultClipboardSetting" not in json.loads(run("no").stdout)
    policy.write_text('{"HomepageLocation":"required","DefaultClipboardSetting":1}')
    result = run("yes")
    data = json.loads(result.stdout)
    assert data["HomepageLocation"] == "required" and data["DefaultClipboardSetting"] == 2
    policy.write_text(result.stdout)
    assert run("yes").stdout == result.stdout
    policy.write_text("not json")
    assert run("yes").returncode != 0
PY
  fi
  preview=$("$BASH" "$script" --self-test --users 'alice,bob' --admins bob --keep ssh --unlisted lock --keep-passwords)
  [[ "$preview" == *"Accounts to LOCK"* && "$preview" == *"22/tcp"* && "$preview" == *"Self-test"* ]] || {
    echo "Unexpected preview for $script"
    echo "$preview"
    exit 1
  }
  for option in --unknown --users --admins --password --keep --unlisted; do
    status=0
    "$BASH" "$script" --self-test "$option" --scan >/dev/null 2>&1 || status=$?
    [[ $status == 2 ]] || { echo "Unexpected status $status for $script $option"; exit 1; }
  done
  for invalid in '--unlisted typo' '--keep-passwords --password sample' '--audit-only'; do
    status=0
    "$BASH" "$script" --self-test $invalid >/dev/null 2>&1 || status=$?
    [[ $status == 2 ]] || exit 1
  done
  (
    source <(sed -n '/^cp_password_stack() {$/,/^}$/p; /^ext7_pam_jumps_ok() {$/,/^}$/p' "$script")
    MIN_LEN=14 PASSWORD_HISTORY=5
    stack=$(cp_password_stack - 1 1 <<'PAM'
# password required pam_unix.so nullok
password optional pam_pwquality.so minlen=4 enforcing=0
password required pam_pwhistory.so remember=9 use_authtok
password [success=1 default=ignore] pam_unix.so obscure nullok md5 remember=2 minlen=6 # keep
password requisite pam_deny.so
password required pam_permit.so
PAM
    )
    [[ "$stack" == '# password required pam_unix.so nullok
password requisite pam_pwquality.so retry=3 minlen=14 enforcing=1 enforce_for_root
password requisite pam_pwhistory.so remember=9 enforce_for_root use_authtok
password [success=1 default=ignore] pam_unix.so obscure sha512 minlen=14 use_authtok # keep
password requisite pam_deny.so
password required pam_permit.so' ]]
    [[ "$(cp_password_stack - 1 1 <<< "$stack")" == "$stack" ]]
    ext7_pam_jumps_ok - <<< "$stack"
    if ext7_pam_jumps_ok - <<< "${stack/success=1/success=6}"; then exit 1; fi
    single='password required pam_unix.so yescrypt minlen=18 use_authtok'
    [[ "$(cp_password_stack - 0 0 <<< "$single")" == 'password required pam_unix.so yescrypt minlen=18 remember=5' ]]
    [[ "$(cp_password_stack - 0 1 <<< "$single")" == 'password requisite pam_pwhistory.so remember=5 enforce_for_root
password required pam_unix.so yescrypt minlen=18 use_authtok' ]]
    for custom in '@include local' 'password required pam_sss.so' "$single"; do
      if cp_password_stack - 1 1 >/dev/null <<< "$custom
$single"; then echo "Accepted a custom PAM stack in $script"; exit 1; fi
    done
    if MIN_LEN=invalid cp_password_stack - 1 1 >/dev/null <<< "$single"; then exit 1; fi
    source <(sed -n '/^ext_smb_min_protocol() {$/,/^}$/p' "$script")
    testparm() { return 1; }
    [[ "$(ext_smb_min_protocol - server <<< 'server min protocol = NT1')" == SMB2 ]]
    [[ "$(ext_smb_min_protocol - client <<< '  CLIENT min protocol = smb3_02')" == SMB3_02 ]]
    testparm() { echo SMB3_11; }
    [[ "$(ext_smb_min_protocol - server <<< 'server min protocol = SMB2')" == SMB3_11 ]]
  )
  (
    source <(sed -n '/^ext_set_password() {$/,/^}$/p' "$script")
    ext_is_operator() { [[ $1 == operator ]]; }
    inlist() { [[ $1 == locked ]]; }
    ext_new_password() { echo sample; }
    warn() { :; }
    ext_fail() { failure=$2; }
    chpasswd() { exit 99; }
    CPX_PWFILE=/dev/null
    CLI_KEEP_PASSWORDS=yes
    ext_set_password alice
    CLI_KEEP_PASSWORDS=no
    ext_set_password operator
    ext_set_password locked
    if ext_set_password alice; then exit 1; fi
    [[ "$failure" == "Could not save password"* ]]
  )
  echo "PASS $script"
done
