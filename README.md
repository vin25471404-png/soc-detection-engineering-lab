# SOC Detection Engineering Lab

เชื่อม Windows Security, Sysmon และ Zeek ให้เป็นเคสที่ตรวจย้อนกลับถึงบรรทัดต้นฉบับได้ ตัวอย่างครอบคลุมการเพิ่มสมาชิกกลุ่ม Administrators การเชื่อมต่อจากโปรเซสนอกโปรไฟล์ และผลเมื่อนำข้อมูลมาช้า ซ้ำ หรือขาดหาย

| โหมด | ข้อมูล | ผลที่ได้ |
| --- | --- | --- |
| Replay | JSONL สังเคราะห์ใน repo | รายงานที่ทำซ้ำได้และการประเมินระดับเคส |
| Lab | Wazuh archives จาก Windows VM และ JSON logs จาก Zeek | ตรวจการเก็บบันทึกจริงแล้วส่งไฟล์ชุดเดียวกันเข้า replay |

```mermaid
flowchart LR
    W["Windows Security และ Sysmon"] --> M["Wazuh Manager"]
    M --> A["archives.json"]
    M --> R["Rule 100473 → alerts.json"]
    P["PCAP ของแล็บ"] --> Z["Zeek conn / dns"]
    A --> D["Python batch replay"]
    Z --> D
    S["Synthetic fixtures"] --> D
    T["Approved changes"] --> D
    D --> J["incidents.json"]
    D --> H["timeline.md"]
```

## Quick Start

จากรากของ checkout ใช้ Python 3.11 ขึ้นไป ตัวโปรแกรมและชุดทดสอบใช้ standard library

```shell
python -m soc_lab replay --scenario case-a
python -m soc_lab replay --scenario case-b --output-dir reports/case-b
python -m soc_lab replay --scenario case-c-missing --output-dir reports/case-c-missing
python -m soc_lab replay --scenario case-c --output-dir reports/case-c
python -m unittest discover -v
python -m tests.evaluate
```

คำสั่งแรกสร้าง `reports/incidents.json` และ `reports/timeline.md` โดยมีเคสเปิดตรวจสอบ 1 รายการ จากนั้นลอง `--scenario case-a-approved` ซึ่งได้บันทึก `approved` 1 รายการและเคสเปิดตรวจสอบ 0 รายการ รายชื่อ scenario อยู่ใน [fixtures/scenarios.json](fixtures/scenarios.json)

ในตัวอย่างเคส A การล็อกอิน `4624` เกิดเมื่อ 09:00 UTC และตามด้วย `4732` เมื่อ 09:02 UTC เครื่องและ Logon ID ตรงกัน ส่วนใบอนุมัติไม่มีรายการที่ตรง ผลคือ `review` ด้วยเหตุผล `approval_not_found` และมี `raw_ref` ไปยังทั้งสองบรรทัด ดู [รายงานสืบสวน](docs/investigation-case-a.md)

## หลักการตรวจจับ

- **A** จับคู่ `4624.TargetLogonId` กับ `4732.SubjectLogonId` บนเครื่องเดียวกัน ภายใน 10 นาทีก่อนเปลี่ยนสมาชิก โดยดูเฉพาะ SID ของกลุ่ม Administrators `S-1-5-32-544` ใบอนุมัติต้องตรงทั้งเครื่อง SID ผู้ดำเนินการ SID สมาชิก SID กลุ่ม และเวลา เคสที่พบเฉพาะการเปลี่ยนสมาชิกยังแสดงเป็น `incomplete` [Microsoft 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Microsoft 4732](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732)
- **B** เชื่อม Sysmon 1 กับ 3 ด้วยเครื่องและ ProcessGuid แล้วจับคู่ Zeek conn ด้วย IP และพอร์ตทั้งสองฝั่ง โปรโตคอล ทิศทาง และเวลา โปรไฟล์ตัวอย่างเฝ้าดู TCP 443/8443 ไปยังเครือข่ายตัวอย่างและอนุญาตพาธของเบราว์เซอร์สมมติ เคสที่จับคู่ได้หลายทางหรือขาดหลักฐานจะแสดงเป็น `incomplete` DNS จากทั้งสองฝั่งช่วยประกอบหลักฐานเมื่อชื่อและ IP ปลายทางสอดคล้องกัน [Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) · [Zeek conn.log](https://docs.zeek.org/en/v9.0.0/reference/logs/conn.html)
- **C** Replay จัดลำดับตามเวลาเกิดเหตุและตัด event ซ้ำก่อนเชื่อมหลักฐาน เปรียบเทียบ `case-c-missing` กับ `case-c` จะได้ incident ID เดิม หลักฐาน 4624 ที่เพิ่มเข้ามาทำให้สถานะเปลี่ยนจาก `incomplete` เป็น `review`

`incidents.json` เก็บทั้งสามสถานะ ดู `summary.review` เพื่ออ่านจำนวนเคสที่เปิดตรวจสอบ `timeline.md` เรียงหลักฐานในแต่ละเคสตามเวลา UTC ค่า `raw_ref` เป็นพาธตามด้วย `#L` และเลขบรรทัด รายงานทั้งคู่มี `report_id` เดียวกัน

## ผลจากชุดประเมินสังเคราะห์ 13 เคส

| วิธี | TP | FP | FN | TN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline เหตุการณ์เดี่ยว | 7 | 4 | 1 | 1 | 7/11 (63.64%) | 7/8 (87.50%) |
| Correlation | 4 | 0 | 4 | 5 | 4/4 (100.00%) | 4/8 (50.00%) |

การตรวจใบอนุมัติและโปรไฟล์เบราว์เซอร์ตัดการแจ้งผิดทั้ง 4 รายการในชุดนี้ การกำหนดให้มีหลักฐานครบทำให้พลาดการเปิดตรวจสอบเพิ่ม 3 รายการ ซึ่งยังปรากฏในรายงานพร้อมข้อจำกัด Replay ชุดประเมินซ้ำเพิ่ม 0 incident และเมื่อเอา Zeek conn ออก เคส B ที่เคยเปิดตรวจสอบทั้ง 2 เคสเปลี่ยนเป็น `incomplete` ดู [วิธีนับและรายละเอียดรายเคส](docs/results.md)

## ใช้กับแล็บของคุณ

เริ่มจาก [คู่มือตั้งแล็บ](docs/lab-setup.md) และ [คู่มือทดสอบกฎ Wazuh](wazuh/README.md) ตั้ง `client_networks`, `destination_networks`, `destination_ports` และ `expected_images` ในสำเนา `fixtures/policy.json` ให้ตรงกับแล็บ แล้วใช้ไฟล์ JSONL ที่เก็บไว้ใน `lab-input/`

```shell
python -m soc_lab replay --input wazuh=lab-input/archives.json --input zeek-conn=lab-input/conn.log --policy lab-input/policy.json --output-dir reports/lab
```

เพิ่ม `--input zeek-dns=lab-input/dns.log` เมื่อมี DNS และเพิ่ม `--approvals lab-input/approved_changes.json` เมื่อมีข้อมูลอนุมัติ สำหรับ Windows อย่างเดียวส่งเฉพาะ `wazuh` ได้ ทุกคำสั่งเป็น batch replay หากหลักฐานมาช้าให้รวมไฟล์เดิมกับไฟล์ที่เพิ่มแล้วรันใหม่ เก็บรายงานไว้คนละโฟลเดอร์เมื่อต้องการเปรียบเทียบ

| โฟลเดอร์ | เนื้อหา |
| --- | --- |
| [soc_lab/](soc_lab/) | Normalize, correlate, replay และ export |
| [fixtures/](fixtures/) | ข้อมูลสังเคราะห์และใบอนุมัติสมมติ |
| [tests/](tests/) | Expected results, ชุดทดสอบ และตัววัดระดับเคส |
| [wazuh/](wazuh/) | Snippets, custom rule และข้อมูลทดสอบ |
| [docs/](docs/) | คู่มือแล็บ หลักฐานการสืบสวน และผลประเมิน |

**สถานะการยืนยัน** · Replay ทดสอบบน Python 3.11.9 แล้ว ตัวอย่างกฎเทียบกับ ruleset Wazuh 4.14.11 ส่วนการเก็บบันทึกสด การรันกฎด้วย Wazuh Manager และการแปลง PCAP จริงยังรอแล็บที่เข้าถึงได้
