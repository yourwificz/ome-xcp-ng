# SPDX-License-Identifier: Apache-2.0
# A stateful xe double. The Python harness replaces the remote shell's xe path.
fake_xe() {
    local cmd=$1 key arg item id target
    shift
    local -A args=()
    for arg in "$@"; do args["${arg%%=*}"]="${arg#*=}"; done
    id=${args[uuid]-}
    key=${args[param-name]-}
    echo "$cmd $*" >>"$base/events"
    case "$cmd" in
        host-param-get) echo host.example.invalid ;;
        host-compute-free-memory) echo 80000000000 ;;
        sr-list) echo "$sr_uuid" ;;
        sr-param-get)
            case "$key" in
                type) echo ext ;;
                content-type) echo user ;;
                name-label) echo "Example SR" ;;
                physical-size) echo 2050101017000 ;;
                physical-utilisation) echo 1000000000 ;;
                *) return 25 ;;
            esac ;;
        pbd-list)
            if [[ $scenario != detached ]]; then echo "$pbd_uuid"; fi ;;
        network-list)
            if [[ $* == *other-config:automatic=true* ]]; then
                case "$scenario" in
                    none) return 0 ;;
                    many) echo "$net_uuid,$other_uuid"; return 0 ;;
                    latechange)
                        if [[ -f $base/changed ]]; then echo "$other_uuid"; return 0; fi ;;
                    switched)
                        if [[ -f $base/lookup ]]; then echo "$other_uuid"; return 0; fi
                        touch "$base/lookup" ;;
                esac
            fi
            echo "$net_uuid" ;;
        network-param-get)
            if [[ $key == other-config ]]; then
                [[ ${args[param-key]} == automatic ]] || return 1
                if [[ $scenario == wrongflag ]]; then echo false; else echo true; fi
            else
                echo "Pool default"
            fi ;;
        template-list) echo "$template_uuid" ;;
        template-param-get)
            if [[ $scenario == populated ]]; then echo '<disk size="0"/>'; else echo "default_template: true"; fi ;;
        vdi-list)
            for item in "$base"/*.name-label; do
                if [[ -f $item && $(cat "$item") == "${args[name-label]}" ]]; then
                    item=${item##*/}
                    echo "${item%.name-label}"
                fi
            done ;;
        vdi-create)
            [[ ${args[virtual-size]} == 445602856960 && ${args[sr-uuid]} == "$sr_uuid" ]] || return 24
            if [[ ${args[name-label]} == *system* ]]; then id=$sys_uuid; else id=$data_uuid; fi
            echo "${args[name-label]}" >"$base/$id.name-label"
            echo "$id" ;;
        vdi-param-get)
            case "$key" in
                name-label|name-description) cat "$base/$id.$key" ;;
                type) echo User ;;
                sr-uuid) echo "$sr_uuid" ;;
                virtual-size) echo 445602856960 ;;
                managed) echo true ;;
                read-only|missing|is-a-snapshot) echo false ;;
                *) return 24 ;;
            esac ;;
        vdi-import)
            [[ ${args[format]} == vhd ]] || return 88
            if [[ $scenario == interrupted ]]; then return 45; fi
            sha256sum "${args[filename]}" | cut -d' ' -f1 >"$base/$id.imported" ;;
        vdi-param-set|vm-param-set|vm-memory-limits-set)
            for arg in "$@"; do
                key=${arg%%=*}
                if [[ $cmd == vm-memory-limits-set ]]; then key="memory-$key"; fi
                echo "${arg#*=}" >"$base/$id.$key"
            done ;;
        vm-list)
            if [[ $scenario == collision || -e $base/vm ]]; then echo "$vm_uuid"; fi ;;
        vm-install)
            [[ ${args[template-uuid]} == "$template_uuid" ]] || return 19
            echo "${args[new-name-label]}" >"$base/$vm_uuid.name-label"
            touch "$base/vm"
            echo "$vm_uuid" ;;
        vm-param-get)
            if [[ $key == power-state ]]; then echo halted
            elif [[ ${args[param-key]-} ]]; then cat "$base/$id.$key:${args[param-key]}"
            else cat "$base/$id.$key"; fi ;;
        vbd-list)
            if [[ ${args[vdi-uuid]-} ]]; then
                target="$base/${args[vdi-uuid]}.vbd"
                if [[ -e $target ]]; then cat "$target"; fi
            elif [[ ${args[vm-uuid]} == "$vm_uuid" && $scenario == added ]]; then echo "$disk0_uuid"; fi ;;
        vbd-create)
            if [[ ${args[device]} == 0 ]]; then
                [[ ${args[vdi-uuid]} == "$sys_uuid" && ${args[bootable]} == true ]] || return 56
                id=$disk0_uuid
            else
                [[ ${args[vdi-uuid]} == "$data_uuid" && ${args[bootable]} == false ]] || return 57
                id=$disk1_uuid
            fi
            echo "$id" >"$base/${args[vdi-uuid]}.vbd"
            echo "${args[device]}" >"$base/$id.userdevice"
            echo "$id" ;;
        vbd-param-get) cat "$base/$id.$key" ;;
        vif-list)
            if [[ -n ${args[MAC]-} ]]; then
                [[ ${args[network-uuid]} == "$(cat "$base/vif")" ]] || return 65
                case "$scenario" in
                    dupmac|snapmac) echo "$other_vif_uuid,$vif_uuid" ;;
                    nomacmatch) return 0 ;;
                    *) echo "$vif_uuid" ;;
                esac
            elif [[ -f $base/vif && ${args[vm-uuid]} == "$vm_uuid" ]]; then echo "$vif_uuid"
            fi ;;
        vif-param-get)
            case "$key" in
                MAC)
                    case "$scenario" in
                        multicast) echo 03:00:00:00:00:01 ;;
                        zeromac) echo 00:00:00:00:00:00 ;;
                        *) echo 02:00:00:00:00:01 ;;
                    esac ;;
                MAC-autogenerated)
                    if [[ $scenario == manualmac ]]; then echo false; else echo true; fi ;;
                device) echo 0 ;;
                vm-uuid) [[ $id == "$other_vif_uuid" ]] || return 63; echo "$peer_owner_uuid" ;;
                network-uuid) cat "$base/vif" ;;
                *) return 52 ;;
            esac ;;
        vif-create)
            [[ ! ${args[mac]+x} && ! ${args[MAC]+x} && ${args[vm-uuid]} == "$vm_uuid" && ${args[device]} == 0 ]] || return 69
            echo "${args[network-uuid]}" >"$base/vif"
            echo "$vif_uuid" ;;
        snapshot-list)
            if [[ $scenario == snapmac && $id == "$peer_owner_uuid" ]]; then echo "$peer_owner_uuid"
            elif [[ -e "$base/snapshot" ]]; then echo "$snap_uuid"; fi ;;
        vm-snapshot)
            [[ ${args[vm]} == "$vm_uuid" ]] || return 39
            [[ -e "$base/$disk0_uuid.userdevice" && -e "$base/$disk1_uuid.userdevice" ]] || return 40
            touch "$base/snapshot"
            echo "$snap_uuid" >"$base/$vm_uuid.snapshots"
            echo "$snap_uuid" ;;
        *) echo "Unexpected command $cmd" >&2; return 45 ;;
    esac
}
