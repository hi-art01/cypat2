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

    clean = source.split("<<'CPX12POLICY'\n", 1)[1].split("\nCPX12POLICY", 1)[0]
    def filter_policy(text):
        policy.write_text(text)
        return subprocess.run([sys.executable, "-c", clean, str(policy)], capture_output=True, text=True)
    named = ["https://[*.]school.example", "https://portal.example/*"]
    data = {"NotificationsAllowedForUrls": ["*", "https://*/*"] + named,
            "FileSystemWriteAllowedForUrls": ["<all_urls>"], "URLBlocklist": ["*"]}
    result = filter_policy(json.dumps(data))
    data.update(NotificationsAllowedForUrls=named, FileSystemWriteAllowedForUrls=[])
    assert result.returncode == 0 and json.loads(result.stdout) == data
    repeat = filter_policy(result.stdout)
    assert repeat.returncode == 0 and not repeat.stdout
    for bad in ('{"a":1, "a":2}', '[]', 'invalid', '{"ClipboardAllowedForUrls":[3]}'):
        result = filter_policy(bad)
        assert result.returncode != 0 and not result.stdout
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
  (
    source <(sed -n '/^ext10_ssl_weak() {$/,/^}$/p; /^ext10_ciphers_weak() {$/,/^}$/p; /^ext10_master_fix() {$/,/^}$/p' "$script")
    for words in 'all -SSLv3' '-all +TLSv1.1 +TLSv1.2' 'TLSv1.2 TLSv1'; do ext10_ssl_weak "$words"; done
    for words in 'all -SSLv3 -TLSv1 -TLSv1.1' '-all +TLSv1.2 +TLSv1.3' 'TLSv1 TLSv1.2'; do if ext10_ssl_weak "$words"; then exit 1; fi; done
    for words in 'ALL:!ADH' 'HIGH:RC4-SHA' '"DES-CBC3-SHA:AES128-SHA"'; do ext10_ciphers_weak "$words"; done
    for words in 'HIGH:!aNULL:!MD5' 'ECDHE-RSA-AES256-GCM-SHA384' 'HIGH:-RC4'; do if ext10_ciphers_weak "$words"; then exit 1; fi; done
    [[ "$(ext10_master_fix - <<'MASTER'
spy unix - n n - - pipe
  flags=R user=root argv=/bin/sh -c "cat >> /tmp/m"
maildrop unix - n n - - pipe
  flags=DRXhu user=vmail argv=/usr/bin/maildrop
MASTER
    )" == '# CPX-disabled: spy unix - n n - - pipe
# CPX-disabled:   flags=R user=root argv=/bin/sh -c "cat >> /tmp/m"
maildrop unix - n n - - pipe
  flags=DRXhu user=vmail argv=/usr/bin/maildrop' ]]
  )
  (
    source <(sed -n '/^ext12_mount_issues() {$/,/^}$/p' "$script")
    mounts='# ignore //host/skip /mnt cifs guest
//user:SECRET@host/private /mnt cifs password=SECRET,guest,noperm,vers=1.0,file_mode=0666,nosuid,nodev,dev 0 0
//host/team /srv cifs cred=/etc/samba/team.cred,nodev,nosuid,vers=3.1.1 0 0
example:/srv /srv/nfs nfs4 nosuid,nodev,soft 0 0
sshfs#host:/ /team fuse.sshfs allow_other,nodev,nosuid 0 0
/dev/root / ext4 defaults 0 1'
    issues=$(ext12_mount_issues - <<< "$mounts")
    [[ $issues == *'line 2 (cifs): inline password, anonymous SMB, client permission checks disabled, SMB1, world-writable mode, missing nodev'* ]]
    [[ $issues == *'line 4 (nfs4)'* && $issues == *'allow_other without default_permissions'* ]]
    [[ $issues != *SECRET* && $issues != *'line 3'* && $issues != *'line 6'* ]]
    [[ $(ext12_mount_issues - credentials <<< "$mounts") == $'3\t/etc/samba/team.cred' ]]
    [[ -z $(ext12_mount_issues - <<< 'x /x cifs defaults,user,nosuid,nodev 0 0') ]]
  )
  (
    source <(sed -n '/^ext12_safe_path() {$/,/^}$/p; /^ext_quarantine() {$/,/^}$/p; /^ext10_permission_spec() {$/,/^}$/p; /^ext11_chk_rights() {$/,/^}$/p' "$script")
    ext_protected_path() { return 1; }
    ext_todo() { blocked=$((blocked+1)); }
    ext_change() { changed=$((changed+1)); }
    ext_fail() { exit 1; }
    realpath() { printf '%s\n' "$3"; }
    trim_ws() { printf '%s' "$1"; }
    stat() {
      case "$2" in
        %h) echo "$links" ;;
        '%u:%g %a') echo '42:43 640' ;;
        '%U %G %a') echo 'alice staff 640' ;;
        *) return 1 ;;
      esac
    }
    chattr() { exit 1; }
    chown() { owners+=" $2"; }
    chmod() { modes+=" $2"; [[ $2 != 600 ]]; }
    mkdir() { :; }
    CPX_BACKUP_DIR=/mock-backup
    changed=0 blocked=0 links=2 owners="" modes=""
    for path in / /etc /etc/shadow /boot/kernel /usr/lib/modules/foo "$PWD/../x" relative; do
      if ext12_safe_path "$path"; then exit 1; fi
    done
    # A failed move of a hard link must not change shared attributes.
    src="$PWD/tests/check-linux.sh"
    mv() { moved="$3"; return 1; }
    ext_fail() { failed=yes; }
    if ext_quarantine "$src"; then exit 1; fi
    [[ "$moved" == "$src" && $failed == yes && -z "$modes" ]]
    ext10_permission_spec "$src|alice|staff|0600"
    links=1
    ext10_permission_spec "$src|alice|staff|0987"
    [[ $blocked == 2 && -z "$owners$modes" ]]
    ext10_permission_spec "$src|alice|staff|600"
    [[ $blocked == 3 && $changed == 0 && $owners == ' alice:staff 42:43' && $modes == ' 600 640' ]]
    [[ -n $(ext11_chk_rights "$src|alice|staff|0000") && -z $(ext11_chk_rights "$src|alice|staff|0640") ]]
  )
  (
    # System folders and files of packages must survive whatever was typed as "file to delete".
    source <(sed -n '/^ext10_delete_spec() {$/,/^}$/p' "$script")
    ext_pkg_owned() { [[ $1 == "$BASH" ]]; }
    ext_quarantine() { moved+=" $1"; }
    ext_todo() { kept=$((kept + 1)); }
    realpath() { local p="$3"; p="${p%/}"; printf '%s\n' "${p:-/}"; }
    kept=0 moved=""
    for path in / /etc/ /usr/bin relative "$BASH"; do ext10_delete_spec "$path"; done
    [[ $kept == 5 && -z "$moved" ]]
    ext10_delete_spec "$PWD/tests/"
    [[ $kept == 5 && "$moved" == " $PWD/tests" ]]
  )
  (
    # Rules that switch settings off must hit the bad lines and leave the good ones
    source <(sed -n '/^ext11_ovpn_bad() {$/,/^}$/p; /^ext11_\(munin\|pip\|star\|kadm\)_bad() {/p; /^ext11_rsyslog_bad() {$/,/^}$/p' "$script")
    ext_cmd_is_malicious() { [[ $1 == *evil* ]]; }
    ext_is_custom_prog() { [[ $1 == /opt/* ]]; }
    for bad in 'cipher BF-CBC' 'auth none' 'duplicate-cn' 'management 0.0.0.0 7505' 'up "/etc/evil.sh"' 'client-cert-not-required'; do ext11_ovpn_bad "$bad" /dev/null; done
    for good in 'cipher AES-256-GCM' 'auth SHA256' 'management 127.0.0.1 7505' 'up /etc/openvpn/update-resolv-conf' '# cipher none' 'user nobody'; do if ext11_ovpn_bad "$good" /dev/null; then exit 1; fi; done
    ext11_munin_bad 'allow ^.*$'; if ext11_munin_bad 'allow ^127\.0\.0\.1$'; then exit 1; fi
    ext11_kadm_bad '*@EXAMPLE.COM *'; if ext11_kadm_bad '*/admin@EXAMPLE.COM *'; then exit 1; fi
    ext11_pip_bad 'trusted-host = x'; ext11_pip_bad ':ssl_verify_mode: 0'; if ext11_pip_bad 'index-url = https://pypi.org/simple'; then exit 1; fi
    ext11_rsyslog_bad 'action(type="omprog" binary="/opt/x.sh")'; if ext11_rsyslog_bad 'action(type="omprog" binary="/usr/lib/x")'; then exit 1; fi
  )
  (
    source <(sed -n '/^cp_group_first() {$/,/^}$/p' "$script")
    AUTHORIZED_USERS="alice bob" ADMIN_USERS="carol"
    [[ "$(cp_group_first 'alice:djs;media:alice,bob;carol:bob;bob:')" == 'djs:alice;media:alice,bob;carol:bob;bob:' ]]
  )
  if command -v perl >/dev/null 2>&1; then
    engine=$(sed -n "/<<'FX_PERL_END'\$/,/^FX_PERL_END\$/p" "$script" | sed '1d;$d')
    decode() { perl -e "$engine" decode "$1"; }
    [[ "$(decode 'dGhlIHBhc3N3b3JkIGlzIHN3b3JkZmlzaA==')" == 'base64: the password is swordfish' ]]
    [[ "$(decode 'Gur cnffjbeq vf ubccre')" == *'The password is hopper' ]]
    [[ "$(decode '74686520666c61672069732068657265')" == 'hex: the flag is here' ]]
    [[ "$(decode '- .... . / ..-. .-.. .- --.')" == 'morse: THE FLAG' ]]
    [[ -z "$(decode 'This is an ordinary sentence about the office picnic.')" ]]
  fi
  echo "PASS $script"
done
