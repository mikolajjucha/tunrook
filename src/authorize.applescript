on run argv
    set helper to quoted form of (item 1 of argv)
    set channel to quoted form of (item 2 of argv)
    do shell script (helper & " " & channel) with prompt "Tunrook needs permission to start the VPN tunnel." with administrator privileges
end run
