try {
    $loginBody = @{ username="admin"; password="admin123" }
    $loginResp = Invoke-RestMethod -Uri "http://localhost:8000/auth/login" -Method Post -Body ($loginBody | ConvertTo-Json) -ContentType "application/json" -ErrorAction Stop
    $token = $loginResp.access_token

    $payloads = @(
        @{ flow_duration=100; total_fwd_packets=5; total_backward_packets=5; flow_bytes_per_s=1000; flow_packets_per_s=10; protocol=6; port=80; destination_port=80; asset_value=5; traffic_spike=$false; source_ip="192.168.1.50" },
        @{ flow_duration=5000; total_fwd_packets=1000; total_backward_packets=0; flow_bytes_per_s=500000; flow_packets_per_s=200; protocol=6; port=443; destination_port=443; asset_value=10; traffic_spike=$true; source_ip="192.168.1.51" },
        @{ flow_duration=200; total_fwd_packets=50; total_backward_packets=50; flow_bytes_per_s=10000; flow_packets_per_s=500; protocol=17; port=53; destination_port=53; asset_value=7; traffic_spike=$false; source_ip="192.168.1.52" },
        @{ flow_duration=1000; total_fwd_packets=2000; total_backward_packets=1000; flow_bytes_per_s=2000000; flow_packets_per_s=3000; protocol=6; port=22; destination_port=22; asset_value=9; traffic_spike=$true; source_ip="192.168.1.53" },
        @{ flow_duration=10; total_fwd_packets=1; total_backward_packets=1; flow_bytes_per_s=100; flow_packets_per_s=0.2; protocol=6; port=8080; destination_port=8080; asset_value=1; traffic_spike=$false; source_ip="192.168.1.54" }
    )

    $results = @()
    $headers = @{ Authorization = "Bearer $token"; "x-api-key" = "dev-secret-key" }

    foreach ($p in $payloads) {
        $resp = Invoke-RestMethod -Uri "http://localhost:8000/analyze" -Method Post -Body ($p | ConvertTo-Json) -Headers $headers -ContentType "application/json"
        $results += [PSCustomObject]@{
            Payload = ($p | ConvertTo-Json -Compress)
            RiskScore = $resp.risk_score
            AnomalyScore = $resp.anomaly_score
            AttackProb = $resp.attack_probability
            RiskLevel = $resp.risk_level
        }
    }

    $corrIp = "192.168.1.100"
    for ($i=1; $i -le 10; $i++) {
        $p = @{ flow_duration=50; total_fwd_packets=10; total_backward_packets=5; flow_bytes_per_s=500; flow_packets_per_s=15; protocol=6; port=445; destination_port=445; asset_value=8; traffic_spike=$true; source_ip=$corrIp }
        $resp = Invoke-RestMethod -Uri "http://localhost:8000/analyze" -Method Post -Body ($p | ConvertTo-Json) -Headers $headers -ContentType "application/json"
        if ($resp.risk_level -eq "High" -or $resp.risk_level -eq "Critical") {
            $results += [PSCustomObject]@{
                Payload = "Correlation Iteration $i ($corrIp)"
                RiskScore = $resp.risk_score
                AnomalyScore = $resp.anomaly_score
                AttackProb = $resp.attack_probability
                RiskLevel = $resp.risk_level
            }
            break
        }
    }

    $results | Sort-Object RiskScore -Descending | Select-Object -First 5 | Format-Table -AutoSize
} catch {
    Write-Error $_
}
