package com.gagan.cvescanner.repository;

import com.gagan.cvescanner.model.Scan;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ScanRepository extends JpaRepository<Scan, Long> {
    List<Scan> findAllByOrderByStartedAtDesc();
}
