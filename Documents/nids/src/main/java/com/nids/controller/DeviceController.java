
package com.nids.controller;

import com.nids.model.Device;
import com.nids.model.ScanResult;
import com.nids.model.Vulnerability;
import com.nids.repository.ScanRepository;

import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class DeviceController {

    private final ScanRepository scanRepository;

    public DeviceController(ScanRepository scanRepository) {
        this.scanRepository = scanRepository;
    }

    // Get latest device details using IP address
    @GetMapping("/device/{ip}")
    public ResponseEntity<Map<String, Object>> getDevice(
            @PathVariable String ip) {

        Map<String, Object> response = new LinkedHashMap<>();

        List<ScanResult> scans = scanRepository.findAll(
                Sort.by(Sort.Direction.DESC, "timestamp")
        );

        if (scans.isEmpty()) {
            response.put("success", false);
            response.put("message", "No scan data available.");
            return ResponseEntity.notFound().build();
        }

        ScanResult latestScan = scans.get(0);

        Device device = latestScan.getDevices() == null
                ? null
                : latestScan.getDevices().get(ip);

        if (device == null) {
            response.put("success", false);
            response.put("message", "Device not found.");
            return ResponseEntity.notFound().build();
        }

        List<Vulnerability> vulnerabilities =
                latestScan.getVulnerabilities() == null
                        ? List.of()
                        : latestScan.getVulnerabilities().stream()
                            .filter(v -> ip.equals(v.getIp()))
                            .toList();

        response.put("success", true);
        response.put("device", device);
        response.put("vulnerabilities", vulnerabilities);

        return ResponseEntity.ok(response);
    }

    // Get complete history of a device across previous scans
    @GetMapping("/devices/{ip}/history")
    public ResponseEntity<Map<String, Object>> getDeviceHistory(
            @PathVariable String ip) {

        Map<String, Object> response = new LinkedHashMap<>();

        try {
            List<ScanResult> scans = scanRepository.findAll(
                    Sort.by(Sort.Direction.DESC, "timestamp")
            );

            List<Map<String, Object>> history = new ArrayList<>();

            Device latestDevice = null;

            for (ScanResult scan : scans) {

                if (scan.getDevices() == null) {
                    continue;
                }

                Device device = scan.getDevices().get(ip);

                if (device == null) {
                    continue;
                }

                if (latestDevice == null) {
                    latestDevice = device;
                }

                List<Vulnerability> deviceVulnerabilities =
                        scan.getVulnerabilities() == null
                                ? List.of()
                                : scan.getVulnerabilities().stream()
                                    .filter(v -> ip.equals(v.getIp()))
                                    .toList();

                Map<String, Object> scanDetails =
                        new LinkedHashMap<>();

                scanDetails.put("scan_id", scan.getId());
                scanDetails.put("timestamp", scan.getTimestamp());
                scanDetails.put("scan_type", scan.getScanType());
                scanDetails.put("scan_source", scan.getScanSource());
                scanDetails.put("status", scan.getStatus());
                scanDetails.put("device", device);
                scanDetails.put("vulnerabilities", deviceVulnerabilities);

                history.add(scanDetails);
            }

            if (latestDevice == null) {
                response.put("success", false);
                response.put("message",
                        "No history found for device: " + ip);

                return ResponseEntity.notFound().build();
            }

            response.put("success", true);
            response.put("ip", ip);
            response.put("hostname", latestDevice.getHostname());
            response.put("operating_system", latestDevice.getOs());
            response.put("mac_address", latestDevice.getMacAddress());
            response.put("total_scans", history.size());
            response.put("history", history);

            return ResponseEntity.ok(response);

        } catch (Exception e) {

            response.put("success", false);
            response.put("message",
                    "Unable to retrieve device history.");

            return ResponseEntity.internalServerError().body(response);
        }
    }
}
