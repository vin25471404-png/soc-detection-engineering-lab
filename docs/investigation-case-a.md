# รายงานสืบสวน · เพิ่มสมาชิก Administrators หลังล็อกอิน

ข้อมูลสังเคราะห์จาก `case-a` เมื่อ 15 มกราคม 2025 ผลการคัดกรองคือ **เปิดตรวจสอบ** ด้วยเหตุผล `approval_not_found`

| เวลา UTC | หลักฐาน | ข้อสังเกต |
| --- | --- | --- |
| 09:00:00 | Security 4624, record 101 | การล็อกอินสำเร็จบน `lab-win-01.example.test` ของบัญชี `lab.operator` ค่า TargetLogonId `0x000A11` |
| 09:02:00 | Security 4732, record 102 | เซสชัน `0xa11` เพิ่ม SID ลงท้าย `-1201` เข้ากลุ่ม Builtin Administrators `S-1-5-32-544` SID ผู้ดำเนินการลงท้าย `-1101` |

ระบบเปรียบเทียบชื่อเครื่องโดยไม่แยกตัวพิมพ์และตัดจุดท้าย FQDN จากนั้นแปลง Logon ID ให้เป็นเลขฐานสิบหกรูปแบบเดียวกัน เหตุการณ์ห่างกัน 2 นาทีและ SID ผู้ดำเนินการสอดคล้องกัน หลักฐานทั้งสองอยู่ที่ [บรรทัด 1](../fixtures/development/case-a.jsonl#L1) และ [บรรทัด 2](../fixtures/development/case-a.jsonl#L2)

อินพุตอนุมัติของการรันนี้คือ [รายการอนุมัติว่าง](../fixtures/empty_approvals.json) เมื่อเปลี่ยนเป็น `case-a-approved` การเปลี่ยนสมาชิกเดิมตรงกับ `CHG-SYN-001` ครบห้าเงื่อนไขและเปลี่ยนเป็น `approved` โดยรหัสเคสคงเดิม

คำถามที่ยังเปิดอยู่คือใบอนุมัติอาจอยู่ในระบบอื่นหรือไม่ และมีหลักฐานอะไรยืนยันว่าการเปลี่ยนสิทธิ์เป็นกิจกรรมตามแผนหรือได้รับอนุมัติย้อนหลัง

```shell
python -m soc_lab replay --scenario case-a --output-dir reports/investigation
```

เปิด `reports/investigation/timeline.md` เพื่ออ่านหลักฐาน และใช้ `incidents.json` ในโฟลเดอร์เดียวกันเพื่อตรวจ `incident_id`, `evidence` และ `open_questions`
