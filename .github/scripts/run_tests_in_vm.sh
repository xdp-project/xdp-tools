#!/bin/bash

ENVVARS="KERNEL_VERSION DID_UNSHARE BPF_CC"

touch ENVVARS
for v in $ENVVARS; do
    val=$(eval echo '$'$v)
    echo "$v=$val" >> ENVVARS
done

touch TEST_OUTPUT
tail -f TEST_OUTPUT &

VIRTME_ARGS=()

# 5.6 has a NULL pointer dereference in psi_trigger_create() that is
# triggered by the modern systemd-udevd writing to cgroup.pressure. Disable
# PSI for that kernel only.
case "$KERNEL_VERSION" in
    5.6.*)
        VIRTME_ARGS+=(--append psi=0)
        ;;
esac

sudo virtme-ng --run kernel --exec .github/scripts/run_tests.sh --rw --memory 2G "${VIRTME_ARGS[@]}"

kill %1

exit "$(cat TEST_RESULT)"
