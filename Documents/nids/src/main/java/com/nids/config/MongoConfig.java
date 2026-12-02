
package com.nids.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.mongodb.core.convert.MappingMongoConverter;

@Configuration
public class MongoConfig {

    @Bean
    public MongoMapKeyConfiguration mongoMapKeyConfiguration(
            MappingMongoConverter converter) {

        return new MongoMapKeyConfiguration(converter);
    }

    public static class MongoMapKeyConfiguration {

        public MongoMapKeyConfiguration(
                MappingMongoConverter converter) {

            converter.setMapKeyDotReplacement("_");

            System.out.println(
                "SUCCESS: MongoDB map key dot replacement configured!"
            );
        }
    }
}
