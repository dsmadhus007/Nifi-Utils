package org.apache.nifi.processors.nifiutils;
import org.apache.nifi.annotation.documentation.CapabilityDescription;
import org.apache.nifi.annotation.documentation.Tags;
import org.apache.nifi.components.PropertyDescriptor;
import org.apache.nifi.flowfile.FlowFile;
import org.apache.nifi.processor.*;
import org.apache.nifi.processor.exception.ProcessException;
import org.apache.nifi.processor.io.InputStreamCallback; // Needed for reading content
import org.apache.nifi.processor.util.StandardValidators;
import org.apache.nifi.stream.io.StreamUtils; // Needed for reading content
import org.json.JSONObject;
import java.io.IOException; // Needed for reading content
import java.io.InputStream; // Needed for reading content
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets; // Needed for reading content
import java.time.Duration;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference; // Needed for reading content
import org.apache.commons.io.IOUtils; // <-- Add this import

@Tags({"example", "ai", "threatintel", "url", "domain", "virustotal", "content"})
@CapabilityDescription("Reads a URL from FlowFile content, checks the domain against VirusTotal API v3, and adds a result attribute.")
public class MaliciousUrl extends AbstractProcessor {

    // --- Property Descriptors ---
    // REMOVED URL_ATTRIBUTE
    public static final PropertyDescriptor RESULT_ATTRIBUTE = new PropertyDescriptor.Builder()
            .name("result-attribute")
            .displayName("Result Attribute")
            .description("The name of the attribute to add with the result ('true' if malicious, 'false' otherwise).")
            .required(true)
            .defaultValue("domain.isMalicious")
            .addValidator(StandardValidators.NON_EMPTY_VALIDATOR)
            .build();

    public static final PropertyDescriptor VT_API_KEY = new PropertyDescriptor.Builder()
            .name("virustotal-api-key")
            .displayName("VirusTotal API Key")
            .description("Your VirusTotal API v3 Key.")
            .required(true)
            .sensitive(true)
            .addValidator(StandardValidators.NON_EMPTY_VALIDATOR)
            .build();

    // --- Relationships ---
    public static final Relationship REL_SUCCESS = new Relationship.Builder()
            .name("success")
            .description("FlowFiles that were successfully checked (malicious or not).")
            .build();
    public static final Relationship REL_FAILURE = new Relationship.Builder()
            .name("failure")
            .description("FlowFiles that failed processing (e.g., invalid URL, API error, read error).")
            .build();
    public static final Relationship REL_NOT_MALICIOUS = new Relationship.Builder()
            .name("not malicious")
            .description("FlowFiles whose domain was determined not to be malicious.")
            .build();
    public static final Relationship REL_MALICIOUS = new Relationship.Builder()
            .name("malicious")
            .description("FlowFiles whose domain was determined to be malicious.")
            .build();


    private List<PropertyDescriptor> descriptors;
    private Set<Relationship> relationships;
    private HttpClient httpClient;

    @Override
    protected void init(final ProcessorInitializationContext context) {
        // Updated descriptor list (removed URL_ATTRIBUTE)
        descriptors = Collections.unmodifiableList(Arrays.asList(RESULT_ATTRIBUTE, VT_API_KEY));
        relationships = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(REL_SUCCESS, REL_FAILURE, REL_NOT_MALICIOUS, REL_MALICIOUS)));

        httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    @Override
    public Set<Relationship> getRelationships() {
        return this.relationships;
    }

    @Override
    public final List<PropertyDescriptor> getSupportedPropertyDescriptors() {
        return descriptors;
    }

    @Override
    public void onTrigger(final ProcessContext context, final ProcessSession session) throws ProcessException {
        FlowFile flowFile = session.get();
        if (flowFile == null) {
            return;
        }

        final String resultAttributeName = context.getProperty(RESULT_ATTRIBUTE).getValue();
        final String apiKey = context.getProperty(VT_API_KEY).getValue();

        // *** MODIFIED: Read URL from FlowFile Content ***
        final AtomicReference<String> urlStringRef = new AtomicReference<>();
        try {
            session.read(flowFile, new InputStreamCallback() {
                @Override
                public void process(InputStream in) throws IOException {
                    // Read the entire content into a byte array
                    byte[] contentBytes = IOUtils.toByteArray(in);
                    // Convert byte array to String (assuming UTF-8 encoding)
                    urlStringRef.set(new String(contentBytes, StandardCharsets.UTF_8));
                }
            });
        } catch (Exception e) {
            getLogger().error("Failed to read FlowFile content for FlowFile {}: {}", flowFile.getId(), e.getMessage(), e);
            session.transfer(flowFile, REL_FAILURE);
            return;
        }

        final String urlString = urlStringRef.get();
        // *************************************************

        if (urlString == null || urlString.isEmpty()) {
            getLogger().error("FlowFile content is empty for FlowFile {}", flowFile.getId());
            session.transfer(flowFile, REL_FAILURE);
            return;
        }

        String domain;
        try {
            URI uri = new URI(urlString.trim()); // Trim whitespace from content
            domain = uri.getHost();
            if (domain == null) {
                throw new URISyntaxException(urlString, "Domain is null");
            }
            if (domain.startsWith("www.")) {
                domain = domain.substring(4);
            }
        } catch (URISyntaxException e) {
            getLogger().error("Invalid URL format '{}' in content for FlowFile {}: {}", urlString, flowFile.getId(), e.getMessage());
            session.transfer(flowFile, REL_FAILURE);
            return;
        }

        try {
            boolean isMalicious = isDomainMalicious(domain, apiKey);

            flowFile = session.putAttribute(flowFile, resultAttributeName, String.valueOf(isMalicious));
            getLogger().info("Checked domain '{}' (from content) for FlowFile {}, result: {}", domain, flowFile.getId(), isMalicious);

            if (isMalicious) {
                session.transfer(flowFile, REL_MALICIOUS);
            } else {
                session.transfer(flowFile, REL_NOT_MALICIOUS);
            }
            session.transfer(flowFile, REL_SUCCESS); // Route original/parent to success if needed

        } catch (Exception e) {
            getLogger().error("Failed to check domain '{}' via VirusTotal API for FlowFile {}: {}", domain, flowFile.getId(), e.getMessage(), e);
            session.transfer(flowFile, REL_FAILURE);
        }
    }

    // --- isDomainMalicious method remains the same as previous example ---
    private boolean isDomainMalicious(String domain, String apiKey) throws Exception {
        String apiUrl = "https://www.virustotal.com/api/v3/domains/" + domain;

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(apiUrl))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/json")
                .header("x-apikey", apiKey)
                .GET()
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        int statusCode = response.statusCode();
        String responseBody = response.body();

        if (statusCode == 200) {
            JSONObject jsonResponse = new JSONObject(responseBody);
            if (jsonResponse.has("data") && jsonResponse.getJSONObject("data").has("attributes")) {
                JSONObject attributes = jsonResponse.getJSONObject("data").getJSONObject("attributes");
                if (attributes.has("last_analysis_stats")) {
                    JSONObject stats = attributes.getJSONObject("last_analysis_stats");
                    if (stats.has("malicious") && stats.getInt("malicious") > 0) {
                        getLogger().debug("Domain '{}' flagged as malicious by {} engines.", domain, stats.getInt("malicious"));
                        return true;
                    } else {
                        getLogger().debug("Domain '{}' not flagged as malicious by any engines.", domain);
                        return false;
                    }
                }
            }
            getLogger().warn("Domain '{}' found on VirusTotal, but no analysis stats available. Assuming not malicious.", domain);
            return false;
        } else if (statusCode == 404) {
            getLogger().info("Domain '{}' not found on VirusTotal. Assuming not malicious.", domain);
            return false;
        } else {
            throw new RuntimeException("VirusTotal API request failed for domain '" + domain + "' - Status: " + statusCode + ", Body: " + responseBody);
        }
    }
}