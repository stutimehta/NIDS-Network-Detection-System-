
package com.nids.model;

public class PortInfo {

    private int port;
    private String service;
    private String state;
    private String version;
    private String protocol;

    public PortInfo() {
        this.protocol = "TCP";
    }

    // Existing constructor: keeps old code compatible
    public PortInfo(int port, String service, String state, String version) {
        this(port, service, state, version, "TCP");
    }

    // New constructor: supports both TCP and UDP
    public PortInfo(int port, String service, String state, String version, String protocol) {
        this.port = port;
        this.service = service;
        this.state = state;
        this.version = version;
        this.protocol = protocol;
    }

    public int getPort() {
        return port;
    }

    public void setPort(int port) {
        this.port = port;
    }

    public String getService() {
        return service;
    }

    public void setService(String service) {
        this.service = service;
    }

    public String getState() {
        return state;
    }

    public void setState(String state) {
        this.state = state;
    }

    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    public String getProtocol() {
        return protocol;
    }

    public void setProtocol(String protocol) {
        this.protocol = protocol;
    }
}
