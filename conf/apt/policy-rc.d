#!/usr/bin/env bash
#
# Copyright (c) 2026 YunoHost Contributors
#
# This file is part of YunoHost (see https://yunohost.org)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <http://www.gnu.org/licenses/>.
#

# Here you can find some resources to understand policy-rc.d
# https://manpages.debian.org/bullseye/init-system-helpers/deb-systemd-invoke.1p.en.html
# and zcat /usr/share/doc/init-system-helpers/README.policy-rc.d.gz
# and the code inside /usr/bin/deb-systemd-invoke to see how it calls /usr/sbin/policy-rc.d ...
# and also invoke-rc.d code too ...

[[ "$1" == "--quiet" ]] && shift 1
[[ "$1" == "--list" ]] && exit 0

id=${1%.service}
action=$2

# Detect actions like "(start)" or "(restart)", which are not well documented
# but existing:
# - https://github.com/formorer/file-rc/blob/643ae5bd2d4043de476fb59521a1a22c82448ae7/README.policy-rc.d#L96-L99
# - https://github.com/formorer/file-rc/blob/643ae5bd2d4043de476fb59521a1a22c82448ae7/invoke-rc.d#L136-L141
# And deny the action.
[[ "$action" =~ ^\((start|restart)\)$ ]] && exit 101

# We just want to control "restart" operations
# Here we voluntarily avoid to forbid nginx 'upgrade' custom action
# cause this action should not cut any connection.
# FIXME Properly managed the multiactions case
[[ "$action" =~ ^(restart|try-restart|start)$ ]] || exit 0

# Authorize to restart if we are not using API in the same time
[[ "$(cat /var/run/moulinette_yunohost.lock 2>/dev/null)" != "" ]] || exit 0
for pid_ynh in $(cat /var/run/moulinette_yunohost.lock 2>/dev/null) ; do
    ps -p $pid_ynh > /dev/null && break
    exit 0
done

# Authorize services that are not listed for delayed restart
# nginx is in this list in the case the custom upgrade action fail
# in this case the nginx postinst try a restart action
DELAYED_SERVICES_FILE=/var/run/yunohost/policy-rc.d.delayed-restarts
services="yunohost-api nginx $(cat $DELAYED_SERVICES_FILE 2>/dev/null)"
[[ " ${services} " == *" ${id} "* ]] || exit 0
service=$id
        
# Forbid to restart, if the service is disabled or is inactive
systemctl is-enabled --quiet "$service" \
    || systemctl is-active --quiet "$service" || exit 101
        
# Wait, max one day, untill apt, dpkg, and yunohost have all finished
# (no more ongoing upgrade or API websocket in use)
# SECONDS is a specific bash var, see https://tldp.org/LDP/abs/html/internalvariables.html
restart_after=$(cat <<EOF 
SECONDS=0
while true
do
    sleep 5
    (( SECONDS < 86400 )) || break
    fuser /var/run/unattended-upgrades.lock &>/dev/null && continue
    fuser /var/lib/dpkg/lock-frontend &>/dev/null && continue
    fuser /var/run/moulinette_yunohost.lock &>/dev/null && continue
    [[ "\$(cat /var/run/moulinette_yunohost.lock 2>/dev/null)" == "" ]] && break
    for pid_ynh in \$(cat /var/run/moulinette_yunohost.lock 2>/dev/null) ; do
        ps -p \$pid_ynh > /dev/null && continue 2
    done
    break
done

systemctl is-enabled --quiet "$service" \
  || systemctl is-active --quiet "$service" || exit 1
systemctl restart $service
EOF
)
systemd-run --no-block --quiet bash -c "$restart_after" && exit 101

exit 0
