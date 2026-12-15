#!/bin/bash

## Info, display at the first time 
## or when its run with -h
function show_info {
    clear
    echo "======= Active Connection ============"
    echo ""
    echo "Display every 2 seconds active connection"
    echo "with Application name, IP Address and Location"
    echo 
    echo "Available options:"
    echo "- select application"
    echo "- change view details with ports/location"
    echo ""
    echo "Press ENTER to continue"
    read X
    clear
    echo "Wait..."

    }

## Active network connections.
## -n -P: numeric IPs and ports (no slow reverse DNS), -w: no warnings,
## -b: don't block on unreachable network drives (e.g. a Time Machine share)
function list_connections {
    lsof -i -n -P -w -b 2>/dev/null | grep -E "(LISTEN|ESTABLISHED)"
    }

## Function to grep all application names
function get_app_names {
    list_connections | cut -d" " -f1 | sort | uniq > .cache/app_names_tmp.lst
    let i=1
    > .cache/app_names.lst
    while read l;
	do
	echo " $i-$l" >> .cache/app_names.lst
	let i=i+1
	done < .cache/app_names_tmp.lst
    rm -rf .cache/app_names_tmp.lst
    }


## Function to display parsed connections
function print_connections {

    prev=`cat .cache/prev_num_lines 2>/dev/null`
    dt=`cat .cache/display_type`
    list_connections | grep "$1" > .cache/connections_tmp
    > .cache/connections.lst
    while read l;
	do
	if [ "$dt" == "g" ]
	    then
	    line=`echo $l | awk '{print $2" "$1" "$3" "$5" "$8" "$9}' | awk -F">" '{print $1" "$2}' | rev | cut -d":" -f2-100 | rev | awk '{print $1" "$2" "$3" "$4" "$5" "$7}'` 
	    ## remote IP without the port; IPv6 comes as [addr]:port, so drop the brackets
	    IP=`echo $l | awk -F">" '{print $2}' | rev | cut -d":" -f2-100 | rev | awk '{print $1}' | tr -d '[]'`
	    country=""; city=""; address=""
	    if [ -n "$IP" ]
		then
		if [ ! -f .cache/"_${IP}" ]
		    then
		    echo "  looking up $IP ..."
		    whois "$IP" > .cache/"_${IP}" 2>/dev/null
		    fi
		## RIPE uses "country:", ARIN "Country:" - match both, first hit only
		country=`grep -i -m1 '^country:' .cache/"_${IP}" | cut -d":" -f2 | xargs`
		city=`grep -i -m1 '^city:' .cache/"_${IP}" | cut -d":" -f2 | xargs`
		address=`grep -i -m1 '^address:' .cache/"_${IP}" | cut -d":" -f2 | xargs`
		fi
	    echo $line" ====> "$country" "$city" "$address"">> .cache/connections.lst
	    
	    fi
	if [ "$dt" == "p" ]
	    then
	    echo $l | awk '{print $2" "$1" "$3" "$5" "$8" "$9}' >> .cache/connections.lst
	    fi
	done < .cache/connections_tmp

    clear
    cat .cache/info.txt
    echo 
    cat .cache/app_names.lst
    echo ""
    date=`date '+%Y-%m-%d_%H:%M:%S'`
    echo "===================="$date"======================"
    echo ""
    cat .cache/connections.lst | sort | uniq
    }


## how often the screen refreshes, in seconds
REFRESH=5

## work in the script's folder (the .cache directory lives here)
cd "$(dirname "$0")" || exit 1

## make sure lsof and whois are installed (offers to install them if not)
. engine/check_deps.sh
check_deps lsof whois || exit 1

## first run
## create cache directory and show info
if [ ! -d .cache ]
    then
    show_info
    mkdir .cache
    fi

## display help
if [ "$1" == "-h" ]
    then
    show_info
    fi

## header
echo " q-Quit, VIEW: g-Geolocation, p-Ports, ENTER-Refresh now " > .cache/info.txt


get_app_names
head -n1 .cache/app_names.lst | cut -d "-" -f2-10 > .cache/app_name
echo "g" > .cache/display_type

app_name=`cat .cache/app_name`


## Main loop
while [ 1 = 1 ]
    do
    app_name=`cat .cache/app_name`
    print_connections "$app_name"
    
    ## Countdown to the next refresh. As soon as you start typing, the countdown
    ## stops and the script waits for ENTER, so input is never cut off.
    ## An empty ENTER refreshes right away.
    echo
    name=""
    for (( left=REFRESH; left>0; left-- ))
	do
	printf "\r\033[KSelect value and press ENTER (refresh in %ds): " "$left"
	if IFS= read -r -t 1 -n 1 first
	    then
	    if [ -n "$first" ]
		then
		printf "\r\033[KSelect value and press ENTER: %s" "$first"
		IFS= read -r rest
		name="$first$rest"
		fi
	    break
	    fi
	done
    if [ ! -z "$name" ]
	then
	## check if variable is not digit
	re='^[0-9]+$'
	if ! [[ $name =~ $re ]]
	    then
	    if [ "$name" == "q" ]
		then
		echo "Bye"
		exit 0
		fi
	    if [ "$name" == "p" ] || [ "$name" == "g" ]
		then
		echo "$name" > .cache/display_type
		fi
	    else
	    ## if is digit, change monitoring application
	    cat .cache/app_names.lst | grep " ${name}-" | cut -d "-" -f2-10 > .cache/app_name
	    fi
	fi

    done
