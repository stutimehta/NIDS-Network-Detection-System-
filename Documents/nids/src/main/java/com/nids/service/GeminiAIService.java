
package com.nids.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.genai.Client;
import com.google.genai.types.GenerateContentResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;

@Service
public class GeminiAIService {

    private static final Logger logger =
            LoggerFactory.getLogger(GeminiAIService.class);

    private static final String MODEL_NAME = "gemini-3.8-flash";

    private static final int MAX_ATTEMPTS = 3;

    // Create ObjectMapper directly instead of Spring injection.
    private final ObjectMapper objectMapper = new ObjectMapper();

    public Map<String, Object> analyzeNetwork(String networkData) {

        /* ========================================
           STEP 1: CHECK API KEY
        ======================================== */

        String apiKey = System.getenv("GEMINI_API_KEY");

        if (apiKey == null || apiKey.isBlank()) {

            throw new IllegalStateException(
                    "GEMINI_API_KEY environment variable not found."
            );
        }

        if (networkData == null || networkData.isBlank()) {

            throw new IllegalArgumentException(
                    "Network scan data is empty."
            );
        }

        /* ========================================
           STEP 2: PREPARE GEMINI PROMPT
        ======================================== */

        String prompt = """
                You are an expert network security analyst.

                Analyze ONLY the network scan evidence below.
                Do not invent devices, IP addresses, ports,
                vulnerabilities, connections or compliance violations.

                Distinguish observed facts from possible risks.
                Missing information must be stated as unknown.

                NETWORK SCAN DATA:
                %s

                Return ONLY one valid JSON object.
                Do not use Markdown fences or extra text.

                Use this exact JSON structure:

                {
                  "securityAssessment": "GOOD, FAIR, or POOR followed by an evidence-based explanation",
                  "riskScore": 0,
                  "riskLevel": "LOW, MEDIUM, HIGH, or CRITICAL",
                  "keyFindings": [
                    "Evidence-based finding"
                  ],
                  "immediateRisks": [
                    "Urgent risk or state that none are evidenced"
                  ],
                  "topologyInsights": "Describe only devices and services actually observed. Do not infer connections.",
                  "recommendations": [
                    "Specific practical action based on scan evidence"
                  ],
                  "complianceConsiderations": "Relevant best-practice considerations without claiming an unsupported violation."
                }

                RULES:

                1. riskScore must be an integer from 0 to 100.

                2. riskLevel must be LOW, MEDIUM, HIGH or CRITICAL.

                3. Use these score bands consistently:
                   0-24 = LOW
                   25-49 = MEDIUM
                   50-74 = HIGH
                   75-100 = CRITICAL

                4. Arrays must always be JSON arrays of strings.

                5. Do not treat every open port as a vulnerability.

                6. Explain uncertainty when scan information is insufficient.

                7. Never invent network connections or device relationships.

                8. Use only actual scan evidence for your assessment.

                9. Keep the report professional and actionable.
                """.formatted(networkData);

        /* ========================================
           STEP 3: CALL GOOGLE GEMINI AI
        ======================================== */

        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {

            try {

                logger.info(
                        "Calling Gemini AI. Attempt {} of {}",
                        attempt,
                        MAX_ATTEMPTS
                );

                Client client = Client.builder()
                        .apiKey(apiKey)
                        .build();

                GenerateContentResponse response =
                        client.models.generateContent(
                                MODEL_NAME,
                                prompt,
                                null
                        );

                String result = response.text();

                if (result == null || result.isBlank()) {

                    throw new IllegalStateException(
                            "Gemini returned an empty analysis."
                    );
                }

                /* ========================================
                   STEP 4: CLEAN GEMINI JSON RESPONSE
                ======================================== */

                result = result.trim()
                        .replaceFirst("^```(?:json)?\\s*", "")
                        .replaceFirst("\\s*```$", "");

                /* ========================================
                   STEP 5: CONVERT JSON INTO JAVA MAP
                ======================================== */

                Map<String, Object> analysis =
                        objectMapper.readValue(
                                result,
                                new TypeReference<Map<String, Object>>() {}
                        );

                /* ========================================
                   STEP 6: VALIDATE AI RESPONSE
                ======================================== */

                validateAnalysis(analysis);

                logger.info(
                        "Gemini AI analysis completed successfully."
                );

                return analysis;

            } catch (Exception e) {

                logger.error(
                        "Gemini AI attempt {} failed: {}",
                        attempt,
                        e.getMessage()
                );

                if (attempt == MAX_ATTEMPTS) {

                    throw new RuntimeException(
                            "Google Gemini AI analysis failed after "
                                    + MAX_ATTEMPTS + " attempts.",
                            e
                    );
                }

                /* ========================================
                   STEP 7: RETRY
                ======================================== */

                try {

                    Thread.sleep(attempt * 3000L);

                } catch (InterruptedException interrupted) {

                    Thread.currentThread().interrupt();

                    throw new RuntimeException(
                            "Gemini AI retry was interrupted.",
                            interrupted
                    );
                }
            }
        }

        throw new RuntimeException(
                "Google Gemini AI analysis is unavailable."
        );
    }

    /* ========================================
       VALIDATE GEMINI RESPONSE
    ======================================== */

    private void validateAnalysis(Map<String, Object> analysis) {

        Object scoreValue = analysis.get("riskScore");

        if (!(scoreValue instanceof Number)) {

            throw new IllegalStateException(
                    "Gemini response is missing a numeric riskScore."
            );
        }

        int score = ((Number) scoreValue).intValue();

        if (score < 0 || score > 100) {

            throw new IllegalStateException(
                    "Gemini riskScore must be between 0 and 100."
            );
        }

        String level = String.valueOf(
                analysis.get("riskLevel")
        ).toUpperCase();

        if (!List.of(
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL"
        ).contains(level)) {

            throw new IllegalStateException(
                    "Gemini returned an invalid riskLevel."
            );
        }

        // Validate required text fields.

        for (String field : List.of(
                "securityAssessment",
                "topologyInsights",
                "complianceConsiderations"
        )) {

            if (!(analysis.get(field) instanceof String)
                    || ((String) analysis.get(field)).isBlank()) {

                throw new IllegalStateException(
                        "Gemini response is missing " + field + "."
                );
            }
        }

        // Validate required list fields.

        for (String field : List.of(
                "keyFindings",
                "immediateRisks",
                "recommendations"
        )) {

            if (!(analysis.get(field) instanceof List<?>)) {

                throw new IllegalStateException(
                        "Gemini response field "
                                + field + " must be an array."
                );
            }
        }
    }
}
