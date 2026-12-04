#!/bin/bash

export $(cat ENVVARS | xargs -d '\n')

# Some Fedora kernels (e.g. 7.3.7-300.fc45) are built with
# CONFIG_MODPROBE_PATH="/usr/bin/modprobe", which does not exist in the
# Ubuntu userspace used by the CI. The kernel then silently fails to
# autoload modules, for example "ip link add type veth" returns
# "Unknown device type". Point the kernel at the real helper, but only
# when the configured path is actually missing.
if [ -r /proc/sys/kernel/modprobe ]; then
    modprobe_path=$(cat /proc/sys/kernel/modprobe)
    if [ ! -x "$modprobe_path" ] && [ -x /usr/sbin/modprobe ]; then
        echo /usr/sbin/modprobe > /proc/sys/kernel/modprobe
    fi
fi

make test V=1 >> TEST_OUTPUT 2>&1
echo $? > TEST_RESULT
