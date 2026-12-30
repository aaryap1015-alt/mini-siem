"""Mini SIEM detection engine - Aarya Patil.
Real data: Loghub OpenSSH logs (655,146 lines, 28.4 days, real SSH server).
Source: https://github.com/logpai/loghub
"""
import math
import re
from collections import Counter, defaultdict

FAILED_RE = re.compile(r"(\d{2}):\d{2}:\d{2} .{0,}Failed password for (?:invalid user +)?(\S{0,}) from ([\d.]+)")
ACCEPTED_RE = re.compile(r"Accepted password for (\S+) from ([\d.]+)")
INVALID_RE = re.compile(r"Invalid user +(\S+) from ([\d.]+)")


def risk_score(failed_count):
    return min(100, round(25 * math.log10(max(failed_count, 1))))


def analyse(path="data/SSH.log"):
    total = failed_total = accepted_total = invalid_total = 0
    failed_by_ip, accepted_by_ip = Counter(), Counter()
    usernames, root_by_ip, failed_by_hour = Counter(), Counter(), Counter()
    users_by_ip = defaultdict(set)

    with open(path, errors="ignore") as f:
        for line in f:
            total += 1
            m = FAILED_RE.search(line)
            if m:
                hour, user, ip = int(m.group(1)), m.group(2) or "(empty)", m.group(3)
                failed_total += 1
                failed_by_ip[ip] += 1
                usernames[user] += 1
                users_by_ip[ip].add(user)
                failed_by_hour[hour] += 1
                if user == "root":
                    root_by_ip[ip] += 1
                continue
            m = ACCEPTED_RE.search(line)
            if m:
                accepted_total += 1
                accepted_by_ip[m.group(2)] += 1
                continue
            if INVALID_RE.search(line):
                invalid_total += 1

    alerts = []
    for ip, count in failed_by_ip.most_common():
        if count >= 1000:
            alerts.append(("CRITICAL", "SSH Brute Force", "T1110 Brute Force",
                           f"{ip} made {count:,} failed login attempts"))
    sprayers = sorted(users_by_ip.items(), key=lambda x: -len(x[1]))
    for ip, users in sprayers:
        if len(users) >= 50:
            alerts.append(("HIGH", "Password Spraying / User Enumeration",
                           "T1110.003 Password Spraying",
                           f"{ip} tried {len(users)} different usernames"))
    root_total = sum(root_by_ip.values())
    alerts.append(("HIGH", "Root Account Targeting", "T1078 Valid Accounts",
                   f"{root_total:,} of {failed_total:,} failed attempts targeted root"))
    for ip, count in accepted_by_ip.items():
        if failed_by_ip[ip] >= 5:
            alerts.append(("MEDIUM", "Success After Failures - Investigate",
                           "T1078 Valid Accounts",
                           f"{ip}: {failed_by_ip[ip]} failures and {count} successful logins"))

    top_attackers = [
        {"ip": ip, "failed": count, "usernames": len(users_by_ip[ip]),
         "risk": risk_score(count)}
        for ip, count in failed_by_ip.most_common(10)
    ]
    return {
        "total_lines": total, "failed": failed_total, "accepted": accepted_total,
        "invalid_users": invalid_total, "unique_attacker_ips": len(failed_by_ip),
        "alerts": alerts, "top_attackers": top_attackers,
        "top_usernames": usernames.most_common(10),
        "failed_by_hour": [failed_by_hour[h] for h in range(24)],
        "peak_hour": failed_by_hour.most_common(1)[0],
    }


if __name__ == "__main__":
    r = analyse()
    print("=" * 60)
    print("MINI SIEM - REAL DATA REPORT (Loghub OpenSSH)")
    print("=" * 60)
    print(f"Total log lines      : {r['total_lines']:,}")
    print(f"Failed logins        : {r['failed']:,}")
    print(f"Successful logins    : {r['accepted']:,}")
    print(f"Invalid user attempts: {r['invalid_users']:,}")
    print(f"Unique attacker IPs  : {r['unique_attacker_ips']:,}")
    print(f"Peak attack hour     : {r['peak_hour'][0]}:00 ({r['peak_hour'][1]:,} failures)")
    print(f"\nTOP 10 ATTACKER IPs")
    for a in r["top_attackers"]:
        print(f"  {a['ip']:<18} {a['failed']:>7,} fails | {a['usernames']:>3} usernames | risk {a['risk']}/100")
    print(f"\nTOP TARGETED USERNAMES")
    for user, count in r["top_usernames"]:
        print(f"  {user:<15} {count:,} attempts")
    print(f"\n{len(r['alerts'])} ALERTS (first 12)")
    for severity, rule, mitre, detail in r["alerts"][:12]:
        print(f"  [{severity}] {rule} ({mitre}) - {detail}")
