
package com.nids.service;

import com.nids.model.Device;
import com.nids.model.PortInfo;

import org.springframework.stereotype.Service;

import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class NetworkScannerService {

    private static final String NMAP_PATH =
            "C:\\Program Files (x86)\\Nmap\\nmap.exe";

    private static final int[] COMMON_PORTS = {
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
        443, 445, 993, 995, 1433, 3306, 3389,
        5432, 6379, 8080, 8443, 27017
    };

    private static final int TIMEOUT = 300;

    // Automatically detect local private IPv4 network
    public String getLocalNetworkRange() {

        try {
            Enumeration<NetworkInterface> interfaces =
                    NetworkInterface.getNetworkInterfaces();

            while (interfaces.hasMoreElements()) {

                NetworkInterface networkInterface =
                        interfaces.nextElement();

                if (!networkInterface.isUp()
                        || networkInterface.isLoopback()
                        || networkInterface.isVirtual()) {
                    continue;
                }

                for (InterfaceAddress interfaceAddress :
                        networkInterface.getInterfaceAddresses()) {

                    InetAddress address =
                            interfaceAddress.getAddress();

                    if (address instanceof Inet4Address
                            && address.isSiteLocalAddress()) {

                        int prefix =
                                interfaceAddress.getNetworkPrefixLength();

                        if (prefix >= 24 && prefix <= 30) {

                            String ip = address.getHostAddress();

                            return getNetworkAddress(ip, prefix)
                                    + "/" + prefix;
                        }
                    }
                }
            }

        } catch (Exception e) {
            System.err.println(
                    "Network detection error: " + e.getMessage()
            );
        }

        return null;
    }

    // Calculate network address
    private String getNetworkAddress(String ip, int prefix) {

        String[] parts = ip.split("\\.");

        int address = 0;

        for (String part : parts) {
            address = (address << 8) | Integer.parseInt(part);
        }

        int mask = -1 << (32 - prefix);
        int network = address & mask;

        return ((network >>> 24) & 255) + "."
                + ((network >>> 16) & 255) + "."
                + ((network >>> 8) & 255) + "."
                + (network & 255);
    }

    // Discover devices using Nmap with Java fallback
    public Map<String, Device> discoverDevices(String networkRange) {

        if (networkRange == null || networkRange.isBlank()) {
            networkRange = getLocalNetworkRange();
        }

        validatePrivateNetwork(networkRange);

        try {
            Map<String, Device> devices =
                    discoverUsingNmap(networkRange);

            if (!devices.isEmpty()) {
                return devices;
            }

            System.out.println(
                    "Nmap returned no devices. Using Java scanner fallback."
            );

        } catch (Exception e) {
            System.err.println(
                    "Nmap discovery failed: " + e.getMessage()
            );
        }

        return discoverUsingJava(networkRange);
    }

    // Validate CIDR and allow only private IPv4 networks
    private void validatePrivateNetwork(String networkRange) {

        if (networkRange == null) {
            throw new IllegalArgumentException(
                    "Local network could not be detected."
            );
        }

        String[] cidr = networkRange.split("/");

        if (cidr.length != 2) {
            throw new IllegalArgumentException(
                    "Invalid network range."
            );
        }

        try {
            InetAddress address = InetAddress.getByName(cidr[0]);

            int prefix = Integer.parseInt(cidr[1]);

            if (!(address instanceof Inet4Address)
                    || !address.isSiteLocalAddress()) {
                throw new IllegalArgumentException(
                        "Only private IPv4 networks are allowed."
                );
            }

            if (prefix < 24 || prefix > 30) {
                throw new IllegalArgumentException(
                        "Use a private network range between /24 and /30."
                );
            }

        } catch (Exception e) {
            throw new IllegalArgumentException(
                    "Invalid private network range: " + e.getMessage(), e
            );
        }
    }

    // Nmap host discovery
    private Map<String, Device> discoverUsingNmap(
            String networkRange) throws Exception {

        List<String> command = new ArrayList<>();

        command.add(NMAP_PATH);
        command.add("-sn");
        command.add("-oX");
        command.add("-");
        command.add(networkRange);

        String output = executeNmap(command, 60000);

        Map<String, Device> devices = new LinkedHashMap<>();

        Pattern hostPattern = Pattern.compile(
                "<host[^>]*>(.*?)</host>",
                Pattern.DOTALL
        );

        Matcher hostMatcher = hostPattern.matcher(output);

        while (hostMatcher.find()) {

            String hostBlock = hostMatcher.group(1);

            if (!hostBlock.contains("state=\"up\"")) {
                continue;
            }

            Matcher ipMatcher = Pattern.compile(
                    "<address addr=\"([0-9.]+)\" addrtype=\"ipv4\""
            ).matcher(hostBlock);

            if (!ipMatcher.find()) {
                continue;
            }

            String ip = ipMatcher.group(1);

            Device device = new Device();

            device.setIp(ip);
            device.setHostname(extractHostname(hostBlock, ip));

            // Extract MAC address during host discovery
            String macAddress = extractMacAddress(hostBlock);

            if (macAddress != null) {
                device.setMacAddress(macAddress);
            }

            device.setOs("Unknown");
            device.setState("UP");
            device.setPorts(new ArrayList<>());
            device.setScanTime(LocalDateTime.now().toString());
            device.setScanType("QUICK");
            device.setRiskLevel("UNKNOWN");

            devices.put(ip, device);
        }

        return devices;
    }

    // Detailed Nmap scanning: TCP, UDP, services, versions and OS
    public Map<String, Device> scanAllDevices(
            Map<String, Device> devices) {

        for (Device device : devices.values()) {

            if (device == null || device.getIp() == null) {
                continue;
            }

            try {
                scanDeviceWithNmap(device);

            } catch (Exception e) {
                System.err.println(
                        "Detailed Nmap scan failed for "
                        + device.getIp() + ": " + e.getMessage()
                );

                scanDeviceFallback(device);
            }
        }

        return devices;
    }

    // Run TCP and UDP scans separately on one device
    private void scanDeviceWithNmap(Device device) throws Exception {

        // 1. Existing TCP detailed scan
        List<String> tcpCommand = new ArrayList<>();

        tcpCommand.add(NMAP_PATH);
        tcpCommand.add("-sV");
        tcpCommand.add("-O");
        tcpCommand.add("--top-ports");
        tcpCommand.add("100");
        tcpCommand.add("-oX");
        tcpCommand.add("-");
        tcpCommand.add(device.getIp());

        String tcpOutput = executeNmap(tcpCommand, 120000);

        List<PortInfo> ports = parseNmapPorts(tcpOutput);

        // Extract MAC address from TCP scan
        String macAddress = extractMacAddress(tcpOutput);

        if (macAddress != null) {
            device.setMacAddress(macAddress);
        }

        // Extract OS information from TCP scan
        String os = extractOs(tcpOutput);

        if (!"Unknown".equals(os)) {
            device.setOs(os);
        }

        // 2. Optimized UDP scan
        // If UDP scanning fails, keep all successful TCP results.
        try {
            List<String> udpCommand = new ArrayList<>();

            udpCommand.add(NMAP_PATH);
            udpCommand.add("-sU");
            udpCommand.add("--top-ports");
            udpCommand.add("10");
            udpCommand.add("--max-retries");
            udpCommand.add("1");
            udpCommand.add("--host-timeout");
            udpCommand.add("30s");
            udpCommand.add("-oX");
            udpCommand.add("-");
            udpCommand.add(device.getIp());

            String udpOutput = executeNmap(udpCommand, 40000);

            List<PortInfo> udpPorts = parseNmapPorts(udpOutput);
            ports.addAll(udpPorts);

            System.out.println(
                    "UDP scan completed for " + device.getIp()
                    + ". Confirmed open UDP ports: " + udpPorts.size()
            );

        } catch (Exception e) {
            System.err.println(
                    "UDP scan failed for " + device.getIp()
                    + ". TCP results will be retained. Reason: "
                    + e.getMessage()
            );
        }

        // Remove duplicate protocol/port combinations
        Map<String, PortInfo> uniquePorts = new LinkedHashMap<>();

        for (PortInfo port : ports) {
            String protocol = port.getProtocol() == null
                    ? "TCP" : port.getProtocol().toUpperCase(Locale.ROOT);

            String key = protocol + "-" + port.getPort();
            uniquePorts.put(key, port);
        }

        device.setPorts(new ArrayList<>(uniquePorts.values()));
        device.setScanType("DETAILED");
        device.setScanTime(LocalDateTime.now().toString());
        device.setState("UP");
    }

    // Parse both TCP and UDP port information from Nmap XML
    private List<PortInfo> parseNmapPorts(String output) {

        List<PortInfo> ports = new ArrayList<>();

        Pattern portPattern = Pattern.compile(
                "<port\\s+protocol=\"([^\"]+)\"\\s+portid=\"(\\d+)\"[^>]*>"
                + "(.*?)</port>",
                Pattern.DOTALL
        );

        Matcher matcher = portPattern.matcher(output);

        while (matcher.find()) {

            String protocol = matcher.group(1).toUpperCase(Locale.ROOT);

            int portNumber = Integer.parseInt(matcher.group(2));

            String portBlock = matcher.group(3);

            // Include only confirmed open ports.
            // UDP open|filtered results are not confirmed open.
            if (!portBlock.contains("state=\"open\"")) {
                continue;
            }

            String service = extractAttribute(
                    portBlock, "service", "name", "UNKNOWN"
            );

            String product = extractAttribute(
                    portBlock, "service", "product", ""
            );

            String version = extractAttribute(
                    portBlock, "service", "version", ""
            );

            String fullVersion = (product + " " + version).trim();

            if (fullVersion.isEmpty()) {
                fullVersion = "Unknown";
            }

            ports.add(new PortInfo(
                    portNumber,
                    service.toUpperCase(Locale.ROOT),
                    "OPEN",
                    fullVersion,
                    protocol
            ));
        }

        return ports;
    }

    // Extract XML attribute
    private String extractAttribute(
            String xml,
            String tag,
            String attribute,
            String fallback) {

        Pattern pattern = Pattern.compile(
                "<" + tag + "\\b[^>]*\\b"
                + attribute + "=\"([^\"]*)\""
        );

        Matcher matcher = pattern.matcher(xml);

        if (matcher.find()) {
            return matcher.group(1)
                    .replace("&amp;", "&")
                    .replace("&quot;", "\"")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">");
        }

        return fallback;
    }

    // Extract hostname from Nmap XML
    private String extractHostname(String hostBlock, String ip) {

        Pattern pattern = Pattern.compile(
                "<hostname name=\"([^\"]+)\""
        );

        Matcher matcher = pattern.matcher(hostBlock);

        return matcher.find() ? matcher.group(1) : getHostname(ip);
    }

    // Extract OS name from Nmap XML
    private String extractOs(String output) {

        Pattern pattern = Pattern.compile(
                "<osmatch name=\"([^\"]+)\""
        );

        Matcher matcher = pattern.matcher(output);

        return matcher.find() ? matcher.group(1) : "Unknown";
    }

    // Extract MAC address from Nmap XML
    private String extractMacAddress(String xml) {

        if (xml == null || xml.isBlank()) {
            return null;
        }

        Pattern pattern = Pattern.compile(
                "<address\\s+addr=\"([0-9A-Fa-f:]{17})\"\\s+addrtype=\"mac\""
        );

        Matcher matcher = pattern.matcher(xml);

        if (matcher.find()) {
            return matcher.group(1).toUpperCase(Locale.ROOT);
        }

        return null;
    }

    // Execute Nmap process safely with timeout
    private String executeNmap(
            List<String> command,
            int timeoutMillis) throws Exception {

        ProcessBuilder builder = new ProcessBuilder(command);

        builder.redirectErrorStream(true);

        Process process = builder.start();

        ExecutorService readerExecutor =
                Executors.newSingleThreadExecutor();

        Future<String> outputFuture =
                readerExecutor.submit(() -> {

                    try (InputStream input =
                            process.getInputStream()) {

                        return new String(
                                input.readAllBytes(),
                                StandardCharsets.UTF_8
                        );
                    }
                });

        try {

            boolean completed =
                    process.waitFor(
                            timeoutMillis,
                            TimeUnit.MILLISECONDS
                    );

            if (!completed) {
                process.destroyForcibly();

                throw new TimeoutException(
                        "Nmap scan timed out."
                );
            }

            String output = outputFuture.get(
                    5, TimeUnit.SECONDS
            );

            if (process.exitValue() != 0) {
                throw new IOException(
                        "Nmap exited with code "
                        + process.exitValue() + ": " + output
                );
            }

            return output;

        } finally {
            readerExecutor.shutdownNow();

            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    // Java scanner fallback
    private Map<String, Device> discoverUsingJava(
            String networkRange) {

        Map<String, Device> devices = new LinkedHashMap<>();

        String[] cidr = networkRange.split("/");

        int prefix = Integer.parseInt(cidr[1]);

        String baseIp = getNetworkAddress(cidr[0], prefix);

        String[] octets = baseIp.split("\\.");

        long base = 0;

        for (String octet : octets) {
            base = (base << 8) | Integer.parseInt(octet);
        }

        int hostCount = 1 << (32 - prefix);

        ExecutorService executor =
                Executors.newFixedThreadPool(20);

        List<Future<Device>> tasks = new ArrayList<>();

        try {

            for (int i = 1; i < hostCount - 1; i++) {

                long current = base + i;

                final String ip =
                        ((current >>> 24) & 255) + "."
                        + ((current >>> 16) & 255) + "."
                        + ((current >>> 8) & 255) + "."
                        + (current & 255);

                tasks.add(executor.submit(
                        () -> scanDevice(ip)
                ));
            }

            for (Future<Device> task : tasks) {

                try {
                    Device device = task.get();

                    if (device != null) {
                        devices.put(device.getIp(), device);
                    }

                } catch (Exception e) {
                    System.err.println(
                            "Device scan error: " + e.getMessage()
                    );
                }
            }

        } finally {
            executor.shutdownNow();
        }

        return devices;
    }

    // Basic Java socket scanner (TCP fallback)
    private Device scanDevice(String ip) {

        try {

            InetAddress address = InetAddress.getByName(ip);

            List<PortInfo> openPorts = new ArrayList<>();

            boolean reachable = address.isReachable(700);

            for (int port : COMMON_PORTS) {

                try (Socket socket = new Socket()) {

                    socket.connect(
                            new InetSocketAddress(ip, port),
                            TIMEOUT
                    );

                    openPorts.add(new PortInfo(
                            port,
                            getServiceName(port),
                            "OPEN",
                            "Unknown",
                            "TCP"
                    ));

                    reachable = true;

                } catch (Exception ignored) {
                    // Closed ports are not added.
                }
            }

            if (!reachable) {
                return null;
            }

            Device device = new Device();

            device.setIp(ip);
            device.setHostname(getHostname(address));
            device.setOs("Unknown");
            device.setState("UP");
            device.setPorts(openPorts);
            device.setScanTime(LocalDateTime.now().toString());
            device.setScanType("QUICK");
            device.setRiskLevel("UNKNOWN");

            return device;

        } catch (Exception e) {
            return null;
        }
    }

    // Fallback detailed scan using Java sockets
    private void scanDeviceFallback(Device device) {

        Device result = scanDevice(device.getIp());

        if (result != null) {
            device.setPorts(result.getPorts());
            device.setHostname(result.getHostname());
            device.setState(result.getState());
            device.setScanType("QUICK");
            device.setScanTime(LocalDateTime.now().toString());
        }
    }

    // Get device hostname
    private String getHostname(InetAddress address) {

        String hostname = address.getCanonicalHostName();

        return hostname.equals(address.getHostAddress())
                ? "Unknown" : hostname;
    }

    private String getHostname(String ip) {

        try {
            return getHostname(InetAddress.getByName(ip));
        } catch (Exception e) {
            return "Unknown";
        }
    }

    // Identify common services
    private String getServiceName(int port) {

        return switch (port) {
            case 21 -> "FTP";
            case 22 -> "SSH";
            case 23 -> "TELNET";
            case 25 -> "SMTP";
            case 53 -> "DNS";
            case 80 -> "HTTP";
            case 110 -> "POP3";
            case 135 -> "RPC";
            case 139 -> "NETBIOS";
            case 143 -> "IMAP";
            case 443 -> "HTTPS";
            case 445 -> "SMB";
            case 993 -> "IMAPS";
            case 995 -> "POP3S";
            case 1433 -> "MSSQL";
            case 3306 -> "MYSQL";
            case 3389 -> "RDP";
            case 5432 -> "POSTGRESQL";
            case 6379 -> "REDIS";
            case 8080 -> "HTTP-ALT";
            case 8443 -> "HTTPS-ALT";
            case 27017 -> "MONGODB";
            default -> "UNKNOWN";
        };
    }
}
