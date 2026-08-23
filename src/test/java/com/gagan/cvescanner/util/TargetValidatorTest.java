package com.gagan.cvescanner.util;

import com.gagan.cvescanner.config.ScannerProperties;
import com.gagan.cvescanner.exception.InvalidTargetException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TargetValidatorTest {

    private TargetValidator validator;

    @BeforeEach
    void setUp() {
        validator = new TargetValidator(new ScannerProperties());
    }

    @Test
    void allowsLocalhostAndRfc1918Addresses() {
        assertThat(validator.validate("localhost").address().isLoopbackAddress()).isTrue();
        assertThat(validator.validate("127.0.0.1").address().isLoopbackAddress()).isTrue();
        assertThat(validator.validate("10.20.30.40").canonicalHost()).isEqualTo("10.20.30.40");
        assertThat(validator.validate("172.16.1.2").canonicalHost()).isEqualTo("172.16.1.2");
        assertThat(validator.validate("192.168.1.10").canonicalHost()).isEqualTo("192.168.1.10");
    }

    @Test
    void rejectsPublicMalformedAndHostnameTargets() {
        assertThatThrownBy(() -> validator.validate("8.8.8.8")).isInstanceOf(InvalidTargetException.class);
        assertThatThrownBy(() -> validator.validate("example.com")).isInstanceOf(InvalidTargetException.class);
        assertThatThrownBy(() -> validator.validate("192.168.1.1/path")).isInstanceOf(InvalidTargetException.class);
        assertThatThrownBy(() -> validator.validate("192.168.001.1")).isInstanceOf(InvalidTargetException.class);
    }

    @Test
    void allowsUniqueLocalIpv6ButRejectsUnspecified() {
        assertThat(validator.validate("fd00::10").address()).isNotNull();
        assertThatThrownBy(() -> validator.validate("::")).isInstanceOf(InvalidTargetException.class);
    }
}
