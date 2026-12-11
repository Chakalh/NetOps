export interface AuditorExamplePreset {
  id: string;
  label: string;
  equipmentType: string;
  statusLabel: "Vulnérable" | "Référence ANSSI";
  summary: string;
  config: string;
}

export const AUDITOR_EXAMPLES: AuditorExamplePreset[] = [
  {
    id: "cisco-access-vuln",
    label: "Cisco IOS — Switch d'accès vulnérable (Telnet / HTTP / SNMP)",
    equipmentType: "Cisco IOS",
    statusLabel: "Vulnérable",
    summary: "Telnet/HTTP actifs, enable password faible, SNMP public RW et Vlan1 actif.",
    config: `version 15.2
no service password-encryption
hostname SW-ACCES-TEST01
!
enable password cisco123
username admin password 0 Admin2024!
!
ip http server
no ip ssh version 2
!
snmp-server community public RW
!
vlan 10
 name PRODUCTION
vlan 20
 name SERVEURS
!
interface GigabitEthernet0/1
 description UPLINK_COEUR
 switchport mode trunk
!
interface GigabitEthernet0/2
 description PC_COMPTA
 switchport mode access
 switchport access vlan 10
!
interface GigabitEthernet0/3
 description PORT_NON_ASSIGNE
 switchport access vlan 1
!
interface Vlan1
 ip address 10.20.0.50 255.255.255.0
 no shutdown
!
line con 0
 password cisco
 login
line vty 0 4
 password telnetpass
 login
 transport input telnet http
!
end`,
  },
  {
    id: "cisco-router-wan-vuln",
    label: "Cisco IOS — Routeur WAN avec ACL permissive (any any)",
    equipmentType: "Cisco IOS",
    statusLabel: "Vulnérable",
    summary: "ACL entrante trop permissive (permit ip any any), transport input all et HTTP ouvert.",
    config: `version 15.7
no service password-encryption
hostname RTR-WAN-AGENCE02
!
enable password routeurpass
username oper privilege 15 password 0 Operateur123
!
ip http server
!
interface GigabitEthernet0/0
 description WAN_OPERATEUR
 ip address 198.51.100.14 255.255.255.248
 ip access-group ACL_WAN_IN in
 no shutdown
!
ip access-list extended ACL_WAN_IN
 permit ip any any
!
line vty 0 4
 login local
 transport input all
!
end`,
  },
  {
    id: "aruba-cx-vuln",
    label: "HPE ArubaOS-CX — Switch Core avec Telnet/HTTP & SNMP public",
    equipmentType: "HPE ArubaOS-CX",
    statusLabel: "Vulnérable",
    summary: "Serveur Telnet actif, interface web HTTP non sécurisée et communauté SNMP par défaut.",
    config: `hostname SW-ARUBA-CAMPUS01
telnet-server
http-server
snmp-server community public
!
vlan 1
vlan 10
    name BUREAUTIQUE
vlan 40
    name WIFI_INVITES
!
interface 1/1/1
    no shutdown
    no routing
    vlan access 1
!
interface 1/1/48
    no shutdown
    no routing
    vlan trunk native 1
    vlan trunk allowed 10,40
!
ssh server vrf default`,
  },
  {
    id: "mikrotik-ros-vuln",
    label: "MikroTik RouterOS — Services ouverts & Firewall permissif",
    equipmentType: "MikroTik RouterOS",
    statusLabel: "Vulnérable",
    summary: "Services telnet/ftp/www activés sans restriction et règle firewall acceptant tout depuis le WAN.",
    config: `/system identity set name=RTR-MIKROTIK-AGENCE
/ip service set telnet disabled=no port=23
/ip service set ftp disabled=no port=21
/ip service set www disabled=no port=80
/ip service set ssh disabled=no port=22
/ip address add address=198.51.100.20/29 interface=ether1
/ip firewall filter add chain=input action=accept in-interface=ether1 comment="TEMP_ALLOW_ALL_WAN"
/ip firewall filter add chain=forward action=accept src-address=0.0.0.0/0 dst-address=0.0.0.0/0`,
  },
  {
    id: "fortigate-wan-vuln",
    label: "FortiGate FortiOS — Admin WAN Telnet/HTTP & Règle ANY-ANY",
    equipmentType: "FortiGate FortiOS",
    statusLabel: "Vulnérable",
    summary: "Administration HTTP/Telnet exposée sur wan1 et politique pare-feu src=all dst=all service=ALL.",
    config: `config system global
    set hostname "FW-AGENCE-LEGACY"
    set admin-sport 80
end
config system interface
    edit "wan1"
        set mode static
        set ip 198.51.100.5 255.255.255.248
        set allowaccess ping https http telnet
    next
end
config firewall policy
    edit 1
        set name "ALLOW_ALL_ANY_ANY"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end`,
  },
  {
    id: "fortigate-ipsec-dmz-vuln",
    label: "FortiGate FortiOS — PSK IPsec faible & DMZ ouverte vers LAN",
    equipmentType: "FortiGate FortiOS",
    statusLabel: "Vulnérable",
    summary: "Clé PSK IPsec triviale, chiffrement DES/MD5 obsolète et flux DMZ autorisé vers LAN.",
    config: `config vpn ipsec phase1-interface
    edit "VPN-PARTENAIRE"
        set interface "wan1"
        set proposal des-md5
        set dhgrp 2
        set remote-gw 203.0.113.55
        set psksecret 123456
    next
end
config firewall policy
    edit 10
        set name "ALLOW_DMZ_TO_LAN_TEMP"
        set srcintf "dmz"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end`,
  },
  {
    id: "pfsense-rules-vuln",
    label: "pfSense / OPNsense — Interface WAN ouverte & WebGUI HTTP",
    equipmentType: "pfSense / OPNsense",
    statusLabel: "Vulnérable",
    summary: "WebGUI en HTTP port 80, règle WAN autorisant tout en entrée et SSH ouvert.",
    config: `# Extrait configuration pfSense (filtres & GUI)
<webgui>
  <protocol>http</protocol>
  <port>80</port>
</webgui>
<ssh>
  <enable>yes</enable>
  <port>22</port>
</ssh>
# Règle pfctl WAN
pass in quick on igb0 proto tcp from any to any port { 22, 80, 3389 } keep state label "ADMIN_WAN_EXPOSED"
pass in quick on igb2 from any to 10.20.0.0/16 keep state label "DMZ_TO_LAN_ANY"`,
  },
  {
    id: "linux-ssh-vuln",
    label: "Linux Debian/Ubuntu — sshd_config permissif (Root & Mots de passe)",
    equipmentType: "Linux Bash / SSH / Netplan",
    statusLabel: "Vulnérable",
    summary: "Port 22 standard, PermitRootLogin yes, mots de passe vides acceptés et X11 actif.",
    config: `# /etc/ssh/sshd_config (non durci)
Port 22
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
X11Forwarding yes
MaxAuthTries 10
# UFW non actif / aucune règle DROP par défaut`,
  },
  {
    id: "linux-ufw-exposed",
    label: "Linux Ubuntu — Script déploiement sans pare-feu & services en clair",
    equipmentType: "Linux Bash / SSH / Netplan",
    statusLabel: "Vulnérable",
    summary: "UFW désactivé, serveur Telnet/FTP installé et mot de passe root en clair.",
    config: `#!/bin/bash
# Script initialisation serveur Ubuntu (non durci)
hostnamectl set-hostname SRV-WEB-TEST01
echo "root:Admin1234!" | chpasswd
apt-get install -y vsftpd telnetd apache2
ufw disable
sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/PasswordAuthentication no/PasswordAuthentication yes/' /etc/ssh/sshd_config
systemctl restart ssh`,
  },
  {
    id: "windows-ad-vuln",
    label: "Windows Server PowerShell — Pare-feu désactivé & SMBv1 actif",
    equipmentType: "Windows Server PowerShell",
    statusLabel: "Vulnérable",
    summary: "Pare-feu Windows désactivé sur tous les profils, SMBv1 activé et mot de passe en clair.",
    config: `# Script PowerShell déploiement Windows Server (à durcir)
Rename-Computer -NewName "SRV-FILE-LEGACY" -Force
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress "10.20.1.25" -PrefixLength 24 -DefaultGateway "10.20.1.1"
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
New-ADUser -Name "AdminBackup" -AccountPassword (ConvertTo-SecureString "Azerty2025!" -AsPlainText -Force) -Enabled $true`,
  },
  {
    id: "cisco-anssi-clean",
    label: "Cisco IOS — Switch durci conforme (Référence ANSSI)",
    equipmentType: "Cisco IOS",
    statusLabel: "Référence ANSSI",
    summary: "Modèle de référence : SSHv2, enable secret, HTTP coupé, DHCP Snooping et BPDU Guard.",
    config: `version 15.2
service password-encryption
hostname SW-CORE-ANSSI01
!
enable secret 9 $9$secureHashPlaceholder
username netadmin privilege 15 secret 9 $9$adminHashPlaceholder
!
no ip http server
no ip http secure-server
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
ip dhcp snooping
ip dhcp snooping vlan 10,20,99
!
interface GigabitEthernet0/1
 description UPLINK_TRUNK_PAREFEU
 switchport mode trunk
 switchport trunk native vlan 99
 switchport trunk allowed vlan 10,20,99
!
interface GigabitEthernet0/2
 description POSTES_PROD
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 spanning-tree bpduguard enable
!
line vty 0 4
 login local
 transport input ssh
!
end`,
  },
  {
    id: "linux-anssi-clean",
    label: "Linux Debian/Ubuntu — SSH durci conforme (Référence ANSSI)",
    equipmentType: "Linux Bash / SSH / Netplan",
    statusLabel: "Référence ANSSI",
    summary: "Modèle de référence : Port 2222, clés SSH uniquement, root interdit et liste AllowUsers.",
    config: `# /etc/ssh/sshd_config (durci ANSSI)
Port 2222
Protocol 2
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
AllowUsers admin_tssr`,
  },
];
