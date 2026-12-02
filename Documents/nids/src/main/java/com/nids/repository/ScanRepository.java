
package com.nids.repository;

import com.nids.model.ScanResult;

import org.springframework.data.mongodb.repository.MongoRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ScanRepository extends MongoRepository<ScanResult, String> {

}
