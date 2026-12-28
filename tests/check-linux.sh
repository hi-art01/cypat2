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
    source <(sed -n '/^ext9_interface_settings() {$/,/^}$/p' "$script")
    temp=$(mktemp -d)
    trap 'rm -f -- "$temp"/ipv4/conf/{eth0,lo,default,tun0}/{send_redirects,accept_redirects} "$temp/ipv6/conf/eth0/accept_source_route"; rmdir -- "$temp"/ipv4/conf/{eth0,lo,default,tun0} "$temp/ipv6/conf/eth0" "$temp"/{ipv4,ipv6}/conf "$temp"/{ipv4,ipv6} "$temp"' EXIT
    mkdir -p "$temp"/ipv4/conf/{eth0,lo,default,tun0} "$temp/ipv6/conf/eth0"
    touch "$temp"/ipv4/conf/{eth0,lo,default,tun0}/{send_redirects,accept_redirects} "$temp/ipv6/conf/eth0/accept_source_route"
    result=$(ext9_interface_settings "$temp" no)
    [[ "$result" == 'net.ipv4.conf.eth0.accept_redirects 0
net.ipv4.conf.eth0.send_redirects 0
net.ipv6.conf.eth0.accept_source_route -1' ]]
    [[ "$(ext9_interface_settings "$temp" yes)" != *'send_redirects'* ]]
  )
  (
    source <(sed -n '/^ext_nfs_render() {$/,/^}$/p; /^ext9_ssh_findings() {$/,/^}$/p; /^ext9_sssd_findings() {$/,/^}$/p' "$script")
    exports='/srv/no_root_squash team(rw,async,no_root_squash,anonuid=0,insecure) other(ro,insecure_locks) # (insecure)
# /srv/backup *(insecure)'
    result=$(ext_nfs_render - no <<< "$exports")
    [[ "$result" == '/srv/no_root_squash team(rw,sync,root_squash,anonuid=65534,secure) other(ro,insecure_locks) # (insecure)
# /srv/backup *(insecure)' ]]
    [[ "$(ext_nfs_render - no <<< "$result")" == "$result" ]]
    [[ "$(ext_nfs_render - yes <<< "$exports")" == "# CPX-disabled: $exports" ]]
    ssh_rules='permitrootlogin yes
passwordauthentication yes
maxauthtries 4
x11forwarding yes
gatewayports yes
allowtcpforwarding remote
disableforwarding yes'
    SSH_ROOT_LOGIN_POLICY=no SSH_PASSWORD_AUTH_POLICY=no
    [[ "$(ext9_ssh_findings root <<< "$ssh_rules")" == 'root login is still permitted' ]]
    [[ "$(ext9_ssh_findings alice <<< "$ssh_rules")" == 'password authentication differs from the README' ]]
    [[ "$(ext9_ssh_findings alice <<< "${ssh_rules/disableforwarding yes/disableforwarding no}")" == *'remote forwarding'* ]]
    findings=$(ext9_sssd_findings - <<'SSSD'
[domain/example]
ldap_tls_reqcert = never
ldap_default_authtok = fixture-private-value
# access_provider = permit
[pam]
offline_credentials_expiration = 0
SSSD
    )
    [[ "$findings" == *'weak LDAP'* && "$findings" == *'offline credentials'* && "$findings" == *'bind credential'* ]]
    [[ "$findings" != *'fixture-private-value'* && "$findings" != *'all domain users'* ]]
  )
  (
    # Point the audit rule directory at a disposable fixture and intercept kernel calls.
    temp=$(mktemp -d)
    trap 'rm -f -- "$temp/active.rules"; rmdir -- "$temp"' EXIT
    source <(sed -n '/^ext9_audit_defaults() {$/,/^}$/p; /^ext6_sed() {$/,/^}$/p' "$script" |
      sed 's|/etc/audit/rules.d/|"$temp"/|g')
    ext_backup() { [[ $1 == "$temp/active.rules" ]]; }
    ext_change() { :; }
    augenrules() { exit 99; }
    auditctl() { [[ "$1" == -s ]] || exit 99; echo 'enabled 2'; }
    ext_todo() { review=$2; }
    CPX9_AUDIT_CHECKED=no
    printf '%s\n' '-a never,task' '-a never,exit -F uid=77' '-e 0' '-f 2' '-e 2' > "$temp/active.rules"
    ext9_audit_defaults
    [[ "$review" == *'locked'* ]]
    [[ "$(cat "$temp/active.rules")" == '# CPX removed unconditional audit suppression: -a never,task
-a never,exit -F uid=77
-e 1
-f 1
-e 2' ]]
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
  (
    source <(sed -n '/^ext9_check_rows() {$/,/^}$/p' "$script")
    before=$'FAIL\tSAME\tOld\nFAIL\tFIRST\tFixed\nPASS\tFIRST\tBroke'
    after=$'PASS\tFixed\tok\nFAIL\tBroke\terr\nPASS\tNew\tok\nPASS\tBroke\tduplicate'
    actual=$(ext9_check_rows <(printf '%s\n' "$before") <(printf '%s\n' "$after"))
    [[ "$actual" == $'Status\tChange\tCheck\nFAIL\tREGRESSED\tBroke\nPASS\tFIXED\tFixed\nPASS\tFIRST\tNew' ]]
  )
  echo "PASS $script"
done
