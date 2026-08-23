package com.gagan.cvescanner.util;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class VersionParserTest {

    private final VersionParser parser = new VersionParser();

    @Test
    void detectsCommonProductVersionFormats() {
        VersionParser.SoftwareVersion ssh = parser.detectSoftware("SSH-2.0-OpenSSH_9.2p1 Ubuntu-2").orElseThrow();
        assertThat(ssh.product()).isEqualTo("OpenSSH");
        assertThat(ssh.version()).isEqualTo("9.2p1");

        VersionParser.SoftwareVersion apache = parser.detectSoftware("Server: Apache/2.4.57").orElseThrow();
        assertThat(apache.product()).isEqualTo("Apache HTTP Server");
        assertThat(apache.parsedVersion().major()).isEqualTo(2);
        assertThat(apache.parsedVersion().minor()).isEqualTo(4);
        assertThat(apache.parsedVersion().patch()).isEqualTo(57);
    }

    @Test
    void comparesVersionsNumericallyInsteadOfLexicographically() {
        assertThat(parser.compare("9.10", "9.2")).isPositive();
        assertThat(parser.compare("2.4.49", "2.4.51")).isNegative();
        assertThat(parser.compare("16.1", "16.1.0")).isZero();
        assertThat(parser.compare("9.2p1", "9.2")).isPositive();
    }
}
