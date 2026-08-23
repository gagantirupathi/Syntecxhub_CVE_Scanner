package com.gagan.cvescanner.repository;

import com.gagan.cvescanner.model.ServiceInfo;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ServiceInfoRepository extends JpaRepository<ServiceInfo, Long> {
    List<ServiceInfo> findByScanIdOrderByPortAsc(Long scanId);
}
