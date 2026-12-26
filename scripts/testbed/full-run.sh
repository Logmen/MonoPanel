#!/usr/bin/env bash
# The whole testbed in one go, the way a release is checked: the package
# upgrade from the previous release on every distribution, the matrix (with
# the hardening checks), three panel-to-panel migrations, the four CMSs on
# every VM, the three foreign sources, doctor everywhere. Prints a summary
# and rewrites .dev/panels.txt and .dev/cms.txt (git-ignored) from the logs.
#
#   full-run.sh                      everything
#   full-run.sh upgrade|matrix|migrate|cms|sources|doctor ...   only these stages
#   full-run.sh checks               the hardening checks once more on the deployed VMs
#   TB_VMS="debian13 alma9" full-run.sh ...   only these VMs, and the migrations between them
#
# With TB_LOCAL=1 (make testbed-full LOCAL=1) it is the testbed on this
# computer: TB_JOBS VMs at a time, each up only while a stage works on it, and
# the logs and the passwords are in .dev/testbed-local/.
#
# The upgrade stage goes first: it resets every VM and leaves it upgraded,
# and the matrix resets them again for the stages after it. The doctor stage
# fails on a warning that scripts/testbed/doctor-expected.sh does not list.
set -uo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root" || exit 2
# shellcheck source=env.sh
. "$root/scripts/testbed/env.sh"
stay_awake "$root/scripts/testbed/full-run.sh" "$@"
L="$TB_DIR/logs"
mkdir -p "$L"
ver=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null | sed 's/^v//')
today=$(date +%F)
vms=${TB_VMS:-$(bash scripts/testbed/testbed.sh names | tr '\n' ' ')}
stages=${*:-"upgrade matrix migrate cms sources doctor"}
summary=()
note() { echo "$*"; summary+=("$*"); }
want() { case " $stages " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
# have <name...>: whether all of them take part in this run
have() { local n; for n in "$@"; do case " $vms " in *" $n "*) ;; *) return 1 ;; esac; done; }
zone="${TB_DNS_LABEL:-tb}.${TB_ZONE:-}"
# panel_at <vm>: where its panel opens from here: its name where that leads to
# the VM (testbed.sh dns), else its address
panel_at() {
	local a
	a=$(ssh -G "$TB_HOST_PREFIX$1" | awk '$1 == "hostname" {print $2}')
	if [ "$TB_BACKEND" = pve ] || [ "$(getent ahostsv4 "$1.$zone" | awk 'NR == 1 {print $1}')" = "$a" ]; then echo "$1.$zone"; else echo "$a"; fi
}
[ "$TB_JOBS" = 0 ] || echo "$TB_JOBS VMs at a time: $vms"

if want upgrade; then
	echo "== upgrade from the previous release ($vms)"
	# shellcheck disable=SC2086 # the names are words
	bash scripts/testbed/testbed.sh upgrade $vms > "$L/upgrade.log" 2>&1; note "upgrade exit $?"
	grep -E '^[a-z0-9]+ +(ok|FAIL|SKIP)' "$L/upgrade.log" | sed 's/^/  /'
	for vm in $vms; do
		grep -a '^FAIL ' "$L/upgrade-$vm.log" 2>/dev/null | sed "s/^/    $vm: /"
	done
fi

if want matrix; then
	echo "== matrix ($vms)"
	# shellcheck disable=SC2086 # the names are words
	bash scripts/testbed/testbed.sh matrix $vms > "$L/matrix.log" 2>&1; note "matrix exit $?"
	grep -E '^[a-z0-9]+ .*(ok|FAIL)$' "$L/matrix.log" | sed 's/^/  /'
	# what the checks of the matrix found
	for vm in $vms; do
		grep -a '^FAIL ' "$L/$vm.log" 2>/dev/null | sed "s/^/    $vm: /"
	done
	# Panel admin passwords, printed once by the bootstrap of each VM.
	{
		echo "# MonoPanel testbed: пароли admin панелей (git-ignored). Прогон $ver, $today."
		echo "# Пароли заданы bootstrap'ом при установке; после make testbed-reset панель ставится заново и пароль меняется."
		echo
		for vm in $vms; do
			pw=$(grep -a -o 'admin password: [^ ]*' "$L/$vm.log" 2>/dev/null | tail -n 1 | cut -d' ' -f3)
			[ -n "$pw" ] && printf '%-11s https://%s:8443/   login: admin   password: %s   # матрица %s, %s\n' "$vm" "$(panel_at "$vm")" "$pw" "$ver" "$today"
		done
	} > "$TB_NOTES/panels.txt.new" && (umask 077; mv "$TB_NOTES/panels.txt.new" "$TB_NOTES/panels.txt"; chmod 600 "$TB_NOTES/panels.txt")
fi

if want checks; then
	echo "== checks on every VM"
	for vm in $vms; do
		slot
		(bash scripts/testbed/testbed.sh checks "$vm" > "$L/checks-$vm.log" 2>&1; echo "$?" > "$L/.rc-checks-$vm"; rest "$vm") &
		sleep 2
	done
	wait
	for vm in $vms; do
		note "checks $vm exit $(cat "$L/.rc-checks-$vm") ($(grep -c '^PASS' "$L/checks-$vm.log") pass, $(grep -c '^FAIL' "$L/checks-$vm.log") fail, $(grep -c '^EXPECTED' "$L/checks-$vm.log") expected, $(grep -c '^SKIP' "$L/checks-$vm.log") skipped)"
		grep '^FAIL ' "$L/checks-$vm.log" | sed 's/^/    /'
		rm -f "$L/.rc-checks-$vm"
	done
fi

if want migrate; then
	echo "== migrations"
	for pair in "ubuntu2404 debian13" "debian12 alma10" "ubuntu2204 ol9"; do
		# shellcheck disable=SC2086 # two names
		set -- $pair
		have "$1" "$2" || { note "migrate $1 → $2 skipped: not both of them are in this run"; continue; }
		bash scripts/testbed/migrate.sh "$1" "$2" > "$L/migrate-$1-$2.log" 2>&1
		note "migrate $1 → $2 exit $? ($(grep -c '^ok ' "$L/migrate-$1-$2.log") ok, $(grep -c '^FAIL' "$L/migrate-$1-$2.log") fail)"
		rest "$1" "$2"
	done
fi

if want cms; then
	echo "== cms on every VM"
	pids=()
	for vm in $vms; do
		slot
		(trap 'rest "$vm"' EXIT; bash scripts/testbed/testbed.sh cms "$vm" > "$L/cms-$vm.log" 2>&1) &
		pids+=($!)
		sleep 3
	done
	i=0
	for vm in $vms; do
		wait "${pids[$i]}"; rc=$?
		# A CMS that failed on a transient download gets one more try on its own.
		if [ $rc -ne 0 ]; then
			failed=$(grep -o '^FAIL  mp cms install [a-z]*' "$L/cms-$vm.log" | awk '{print $5}' | sort -u | tr '\n' ' ')
			if [ -n "$failed" ]; then
				slot
				# shellcheck disable=SC2086 # the names are words
				bash scripts/testbed/testbed.sh cms "$vm" $failed > "$L/cms-$vm-retry.log" 2>&1; rc2=$?
				rest "$vm"
				note "cms $vm exit $rc (fail: $failed) → retry exit $rc2"
				grep '^CREDS ' "$L/cms-$vm-retry.log" >> "$L/cms-$vm.log"
				rc=$rc2
			fi
		fi
		note "cms $vm exit $rc (creds $(grep -c '^CREDS ' "$L/cms-$vm.log"), fail $(grep -c '^FAIL' "$L/cms-$vm.log"), notes $(grep -c '^note ' "$L/cms-$vm.log"))"
		i=$((i + 1))
	done
	{
		echo "# MonoPanel testbed: CMS, установленные панелью (mp cms install) для проверки пресетов (git-ignored). Прогон $ver, $today."
		echo "# Пользователь панели cms, базы cms_<cms>, сайты по HTTP (частная сеть). Битрикс — пробная «Старт», «Чистая установка» из Маркетплейса."
		echo
		for vm in $vms; do
			grep -a '^CREDS ' "$L/cms-$vm.log" 2>/dev/null | awk -v vm="$vm" '{printf "%-11s %-9s %-60s admin %s\n", vm, $2, $3, $5}'
		done
	} > "$TB_NOTES/cms.txt.new" && (umask 077; mv "$TB_NOTES/cms.txt.new" "$TB_NOTES/cms.txt"; chmod 600 "$TB_NOTES/cms.txt")
fi

if want sources; then
	echo "== foreign sources"
	# On this computer the sources are there only once somebody has made them.
	there="fastpanel bitrixvm bitrixvm7"
	[ "$TB_BACKEND" = pve ] || there=$(bash scripts/testbed/testbed.sh status | awk -v p="$TB_HOST_PREFIX" 'index($1, p) == 1 && $3 != "absent" {print substr($1, length(p) + 1)}' | xargs)
	declare -A skip=()
	for pair in "fastpanel rocky9" "bitrixvm debian13" "bitrixvm7 ubuntu2404"; do
		# shellcheck disable=SC2086 # two names
		set -- $pair
		if ! have "$2"; then
			skip[$1]="$2 is not in this run"
			continue
		elif [[ " $there " != *" $1 "* ]]; then
			skip[$1]="no such VM on this testbed (testbed.sh up $1, then sources.sh install and seed)"
			continue
		fi
		# two VMs each: on this computer one pair after the other
		[ "$TB_JOBS" = 0 ] || wait
		(bash scripts/testbed/sources.sh migrate "$1" "$2" > "$L/sources-migrate-$1.log" 2>&1; echo "$?" > "$L/.rc-$1"; rest "$1" "$2") &
	done
	wait
	for s in fastpanel bitrixvm bitrixvm7; do
		if [ -n "${skip[$s]:-}" ]; then
			note "source $s skipped: ${skip[$s]}"
			continue
		fi
		note "source $s exit $(cat "$L/.rc-$s") ($(grep -c '^  ok ' "$L/sources-migrate-$s.log") ok, $(grep -c '^  FAIL' "$L/sources-migrate-$s.log") fail)"
		rm -f "$L/.rc-$s"
	done
fi

if want doctor; then
	echo "== doctor (the warnings allowed: scripts/testbed/doctor-expected.sh)"
	ex_where=() ex_name=() ex_detail=() ex_why=()
	expect() { ex_where+=("$1"); ex_name+=("$2"); ex_detail+=("$3"); ex_why+=("$4"); }
	# shellcheck source=doctor-expected.sh
	. scripts/testbed/doctor-expected.sh
	# allowed <"vm kernel context mail=…"> <the line after "[WARN] ">: why
	# doctor-expected.sh allows that warning; false when it does not
	allowed() {
		local i rest
		for i in "${!ex_name[@]}"; do
			[[ $1 =~ ${ex_where[$i]} ]] || continue
			[[ $2 == "${ex_name[$i]} "* ]] || continue
			rest=${2#"${ex_name[$i]}"}
			rest=${rest#"${rest%%[! ]*}"}
			[[ $rest =~ ${ex_detail[$i]} ]] || continue
			echo "${ex_why[$i]}"
			return 0
		done
		return 1
	}
	for vm in $vms; do
		wake "$vm"
		# the matrix's deploys: context "deploy" for doctor-expected.sh, and
		# whether the panel's mail server is installed (mail=installed|none)
		ssh -o BatchMode=yes -o ConnectTimeout=10 "$TB_HOST_PREFIX$vm" 'echo "kernel $(uname -r)"; if MP_LANG=en mp --json mail status 2>/dev/null | grep -q "\"installed\": *true"; then echo "mail installed"; else echo "mail none"; fi; MP_LANG=en mp doctor 2>&1' > "$L/doctor-$vm.log"; rc=$?
		rest "$vm"
		kernel=$(sed -n '1s/^kernel //p' "$L/doctor-$vm.log")
		mail=$(sed -n '2s/^mail //p' "$L/doctor-$vm.log")
		unexpected=0
		lines=()
		while IFS= read -r line; do
			if why=$(allowed "$vm $kernel deploy mail=${mail:-none}" "${line#\[WARN\] }"); then
				lines+=("    expected    $line" "                ($why)")
			else
				unexpected=$((unexpected + 1))
				lines+=("    UNEXPECTED  $line")
			fi
		done < <(grep -a '^\[WARN\]' "$L/doctor-$vm.log")
		note "doctor $vm exit $rc: $(grep -cE '^\[(FAIL|fail)\]' "$L/doctor-$vm.log") fail, $(grep -cE '^\[(WARN|warn)\]' "$L/doctor-$vm.log") warn, $unexpected unexpected — $(grep -o '[^ ]* checks.*' "$L/doctor-$vm.log" | tail -n 1)"
		grep -aE '^\[(FAIL|fail)\]' "$L/doctor-$vm.log" | sed 's/^/    /'
		[ "${#lines[@]}" -eq 0 ] || printf '%s\n' "${lines[@]}"
	done
fi

echo; echo "===== SUMMARY $ver $today"; printf '%s\n' "${summary[@]}"
printf '%s\n' "${summary[@]}" | grep -qE 'exit [1-9]|[1-9][0-9]* fail,|[1-9][0-9]* unexpected' && exit 1 || exit 0
