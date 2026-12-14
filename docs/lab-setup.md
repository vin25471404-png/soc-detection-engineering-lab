# ตรวจการเก็บบันทึกในแล็บ

ใช้ Windows VM หนึ่งเครื่องกับ Wazuh Manager เดิม ตั้งขอบเขตเครือข่ายไว้ในแล็บ ถ้าต้องติดตั้งใหม่ ใช้ขั้นตอน Docker แบบ single-node ของ Wazuh ซึ่งครอบคลุมการสร้างใบรับรอง การเริ่ม services และการเข้า Dashboard ตัวอย่าง config ใน repo อ้างอิง Wazuh 4.14.11 และ Zeek 9.0.0 [Wazuh Docker single-node](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) · [Zeek Quick Start](https://docs.zeek.org/en/v9.0.0/quickstart.html)

## 1. Security และ Sysmon ที่ Windows VM

1. ใน Wazuh Dashboard เปิด **Agents management → Endpoints** และตรวจว่า Windows agent แสดง **Active** จดชื่อเครื่องที่เห็นใน Windows Event และ ID ของ agent
2. ล็อกอินบัญชีแล็บตามปกติ แล้วใน Event Viewer เปิด **Windows Logs → Security** และหา 4624 ตรวจว่า **Success** เปิดอยู่สำหรับ **Audit Security Group Management** ภายใต้ **Advanced Audit Policy Configuration → Account Management** ผ่าน local policy หรือ GPO ที่มีผล ใช้ 4732 จาก fixture สำหรับการทดสอบเคส [Microsoft 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Microsoft Audit Security Group Management](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
3. ตรวจ `C:\Program Files (x86)\ossec-agent\ossec.conf` และการตั้งค่ากลุ่ม agent ที่ Manager ใช้ร่วมกัน ให้มีการเก็บ `Security` และไม่มีรายการซ้ำ ตรวจว่า filter เดิมยอมให้ผ่าน 4624/4732 แล้วเพิ่ม [ช่อง Sysmon](../wazuh/windows-sysmon.localfile.xml) ภายใน `<ossec_config>` เมื่อยังไม่มีช่องนี้ [Wazuh log collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html) · [Wazuh Sysmon integration](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)
4. ใน PowerShell ที่มีสิทธิ์ผู้ดูแล ใช้ `Restart-Service -Name Wazuh` แล้วตรวจ **Active** อีกครั้ง

สำหรับเคส B ตรวจว่า Sysmon config เก็บ Event 1, 3 และ 22 ให้โปรเซสทดสอบ Event 3 ปิดโดยปริยาย ให้เพิ่มเงื่อนไข `NetworkConnect` สำหรับ image ของไคลเอนต์ทดสอบใน config เดิม แล้วตรวจ Event 3 หลังเรียกใช้งานเว็บในแล็บ [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) · [Microsoft Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## 2. Archive และยืนยันว่าบันทึกเข้า Wazuh

ตั้ง `<logall_json>yes</logall_json>` ใน `<global>` เดิมที่ Manager ใช้ บน Linux ไฟล์อยู่ที่ `/var/ossec/etc/ossec.conf` จากนั้นใช้ `sudo systemctl restart wazuh-manager` ส่วน Docker single-node ให้แก้ `single-node/config/wazuh_cluster/wazuh_manager.conf` แล้วเรียก `docker compose restart wazuh.manager` จาก `single-node/` [Wazuh Event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html) · [Single-node Compose v4.14.11](https://github.com/wazuh/wazuh-docker/blob/v4.14.11/single-node/docker-compose.yml)

ที่ Windows VM เปิดแอปธรรมดา เช่น Notepad แล้วดู Sysmon 1 ใน **Applications and Services Logs → Microsoft → Windows → Sysmon → Operational** หรือใช้ PowerShell

```powershell
$since = Get-Date
Start-Process notepad.exe
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since
} -MaxEvents 20 |
    Where-Object { $_.ToXml() -match '(?i)\\notepad\.exe' } |
    Select-Object MachineName, Id, RecordId, @{Name='Utc'; Expression={$_.TimeCreated.ToUniversalTime()}}, Message
```

ถ้า Event 1 ยังไม่ปรากฏ ให้รอจนเห็นหน้าต่างแอปและเรียกส่วน `Get-WinEvent` ซ้ำโดยใช้ค่า `$since` เดิม ตรวจ image ใน Windows log และจับคู่ด้วย **เครื่อง, systemTime UTC, Event ID และ record ID** ใน archives ใช้คำสั่งนี้ที่ Linux Manager หรืออ่านด้วย `docker compose exec -T wazuh.manager cat /var/ossec/logs/archives/archives.json` แล้วใช้ `jq` กรองบน host เปลี่ยน `101` เป็น record ID ที่เห็นใน Windows

```bash
sudo jq -c --arg record '101' '
  select(.data.win.system.channel == "Microsoft-Windows-Sysmon/Operational"
    and (.data.win.system.eventID | tostring) == "1"
    and (.data.win.system.eventRecordID | tostring) == $record)
  | {agent: .agent.name, event: .data.win.system, image: .data.win.eventdata.image}
' /var/ossec/logs/archives/archives.json
```

ตรวจ 4624 ใน archives หลังล็อกอินปกติด้วย `channel == "Security"` และ `eventID == "4624"` เก็บ JSONL จาก archives เพื่อทำ timeline เพราะมีเหตุการณ์ที่ไม่ผ่านเกณฑ์ของ alerts ส่วนการตรวจผลกฎดูที่ `/var/ossec/logs/alerts/alerts.json` [Wazuh Event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)

## 3. ทดสอบกฎและนำ Zeek เข้ามา

1. ใช้ [ชุดทดสอบ Wazuh](../wazuh/README.md) ตรวจ field และ rule ID ทั้งสามกรณี
2. จับทราฟฟิกที่จุดที่เห็น IP และพอร์ตเดียวกับ Windows VM เช่น ที่อินเทอร์เฟซของ VM หรือจุดสังเกตก่อน NAT ให้ Windows เปิดเว็บทดสอบในแล็บด้วยโปรเซสที่อยู่ใน config ของ Sysmon และบันทึกเป็น `lab-benign.pcap`
3. บนเครื่อง Linux ที่มี Zeek สร้างไดเรกทอรีว่าง คัดลอก PCAP เข้าไป แล้วรัน `zeek -r lab-benign.pcap LogAscii::use_json=T` ตรวจ `conn.log` และ `dns.log` เมื่อ PCAP มี DNS ตรวจเวลาและ flow tuple ใน `conn.log` กับ Sysmon 3 [Zeek Quick Start](https://docs.zeek.org/en/v9.0.0/quickstart.html)
4. จากราก repo สำรองไฟล์ไว้ใน `lab-input/` ปรับสำเนา policy ให้ตรง subnet, IP/พอร์ต และพาธเบราว์เซอร์ แล้วใช้คำสั่ง [Lab replay](../README.md#ใช้กับแล็บของคุณ) ให้ใช้ไฟล์ช่วงเวลาที่ครอบคลุมทั้งจุดเริ่มโปรเซสและการเชื่อมต่อ

## หลักฐานสำหรับปิดงานแล็บ

| สิ่งที่ต้องยืนยัน | บันทึกที่จะเก็บในแล็บ |
| --- | --- |
| Agent Active, 4624 และ Group Management Success | เวอร์ชัน Windows/agent, agent ID, เวลา UTC, Event Record ID และค่าที่ audit policy แสดง |
| Sysmon 1 เข้า Wazuh | เวลา UTC เครื่อง Event ID และ record ID ที่ตรงกันทั้ง Event Viewer กับ archives |
| กฎ Wazuh | เวอร์ชัน Manager, decoder ที่ใช้ทดสอบ และ rule ID ที่พบทั้งสามกรณี |
| Zeek offline | เวอร์ชัน Zeek, เวลาและ 5-tuple ที่ตรงกับ Sysmon 3 และชื่อโปรเซสใน Sysmon 1 |

สถานะ ณ การจัดทำ repo รอบนี้ **รอการยืนยันในแล็บจริง** การเปิด VM ที่ลงทะเบียนไว้ติดที่ไฟล์กำหนดค่าไม่อยู่ในพาธเดิม และไม่พบ Wazuh Manager หรือ Zeek ที่รันได้ในสภาพแวดล้อมนี้ ส่วนชุด replay และการตรวจเงื่อนไข XML ด้วย Python รันได้แล้ว

เก็บ archives, approvals, PCAP และภาพจากแล็บไว้ในพื้นที่ส่วนตัว ข้อมูลที่จะเผยแพร่ใช้ชื่อและ IP สมมติแบบที่อยู่ใน fixtures
