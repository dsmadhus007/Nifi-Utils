package org.apache.nifi.processors.nifiutils;

// DJL Imports
import ai.djl.Application;
import ai.djl.inference.Predictor;
import ai.djl.repository.zoo.Criteria;
import ai.djl.repository.zoo.ZooModel;
import ai.djl.training.util.ProgressBar;
import ai.djl.translate.TranslateException;
import ai.djl.modality.Classifications; // Use this for classification results

// NiFi Imports
import org.apache.nifi.annotation.behavior.ReadsAttribute;
import org.apache.nifi.annotation.behavior.WritesAttribute;
import org.apache.nifi.annotation.behavior.WritesAttributes;
import org.apache.nifi.annotation.documentation.CapabilityDescription;
import org.apache.nifi.annotation.documentation.Tags;
import org.apache.nifi.annotation.lifecycle.OnScheduled;
import org.apache.nifi.annotation.lifecycle.OnUnscheduled;
import org.apache.nifi.components.PropertyDescriptor;
import org.apache.nifi.expression.ExpressionLanguageScope;
import org.apache.nifi.flowfile.FlowFile;
import org.apache.nifi.processor.*;
import org.apache.nifi.processor.exception.ProcessException;
import org.apache.nifi.processor.util.StandardValidators;
import org.apache.commons.lang3.StringUtils; // For checking blank strings

// Standard Java Imports
import java.util.*;

@Tags({"ai", "nlp", "classification", "command", "security", "djl"})
@CapabilityDescription("Reads a command line string from a FlowFile attribute, classifies it as potentially malicious or benign using a local DJL model, adds attributes, and routes.")
@ReadsAttribute(attribute = "command.line.attribute", description = "The name of the attribute containing the command line string to classify.")
@WritesAttributes({
        @WritesAttribute(attribute="command.classification", description="The predicted classification (e.g., MALICIOUS, BENIGN, or model-specific labels like LABEL_0, LABEL_1)."),
        @WritesAttribute(attribute="command.score", description="The confidence score of the top prediction (0.0 to 1.0).")
})
public class MaliciousCommandProcessor extends AbstractProcessor {

    // --- Properties ---
    public static final PropertyDescriptor COMMAND_LINE_ATTRIBUTE = new PropertyDescriptor.Builder()
            .name("command-line-attribute")
            .displayName("Command Line Attribute")
            .description("The name of the FlowFile attribute containing the command line string to classify.")
            .required(true)
            .defaultValue("process.command_line") // Default to ECS field name
            .expressionLanguageSupported(ExpressionLanguageScope.FLOWFILE_ATTRIBUTES)
            .addValidator(StandardValidators.ATTRIBUTE_EXPRESSION_LANGUAGE_VALIDATOR)
            .build();

    public static final PropertyDescriptor CLASSIFICATION_ATTRIBUTE_NAME = new PropertyDescriptor.Builder()
            .name("classification-attribute-name")
            .displayName("Classification Attribute Name")
            .description("The name of the attribute to store the resulting classification label.")
            .required(true)
            .defaultValue("command.classification")
            .addValidator(StandardValidators.NON_EMPTY_VALIDATOR)
            .build();

    public static final PropertyDescriptor SCORE_ATTRIBUTE_NAME = new PropertyDescriptor.Builder()
            .name("score-attribute-name")
            .displayName("Score Attribute Name")
            .description("The name of the attribute to store the confidence score of the top classification.")
            .required(true)
            .defaultValue("command.score")
            .addValidator(StandardValidators.NON_EMPTY_VALIDATOR)
            .build();

    public static final PropertyDescriptor MALICIOUS_LABEL = new PropertyDescriptor.Builder()
            .name("malicious-label")
            .displayName("Malicious Label")
            .description("The exact label returned by the model that signifies a malicious classification.")
            .required(true)
            .defaultValue("MALICIOUS") // Adjust based on your model's actual output labels
            .addValidator(StandardValidators.NON_EMPTY_VALIDATOR)
            .build();

    // --- Relationships ---
    public static final Relationship REL_MALICIOUS = new Relationship.Builder()
            .name("malicious")
            .description("FlowFiles classified as potentially malicious.")
            .build();
    public static final Relationship REL_BENIGN = new Relationship.Builder()
            .name("benign")
            .description("FlowFiles classified as benign.")
            .build();
    public static final Relationship REL_FAILURE = new Relationship.Builder()
            .name("failure")
            .description("FlowFiles that failed processing (e.g., empty input, model error).")
            .build();

    private List<PropertyDescriptor> descriptors;
    private Set<Relationship> relationships;

    // --- DJL Model Resources ---
    private ZooModel<String, Classifications> model; // Input: String, Output: Classification results
    private Predictor<String, Classifications> predictor;

    @Override
    protected void init(final ProcessorInitializationContext context) {
        descriptors = Collections.unmodifiableList(Arrays.asList(
                COMMAND_LINE_ATTRIBUTE, CLASSIFICATION_ATTRIBUTE_NAME, SCORE_ATTRIBUTE_NAME, MALICIOUS_LABEL
        ));
        relationships = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
                REL_MALICIOUS, REL_BENIGN, REL_FAILURE
        )));
    }

    @OnScheduled
    public void loadModel(final ProcessContext context) {
        getLogger().info("Loading command line classification model...");
        try {
            // Define criteria to load a text classification model.
            // *** IMPORTANT: Replace with a model fine-tuned for malicious commands if possible. ***
            // Using a generic BERT for sequence classification as a placeholder.
            Criteria<String, Classifications> criteria = Criteria.builder()
                    //.optApplication(Application.NLP.TEXT_CLASSIFICATION)
                    .setTypes(String.class, Classifications.class) // Input text, Output classification
                    .optEngine("PyTorch")
                    // Using a generic BERT model - accuracy for malicious commands might be low.
                    // Replace with a fine-tuned model's DJL URI or path if you have one.
                    //.optModelUrls("djl://ai.djl.huggingface.pytorch/bert-base-uncased")
                    //.optModelUrls("djl://ai.djl.huggingface.pytorch/roberta-large-mnli")
                    .optModelUrls("djl://ai.djl.huggingface.pytorch/distilbert-base-uncased-finetuned-sst-2-english")
                    // If using a local model: .optModelPath(Paths.get("/path/to/your/model"))
                    .optProgress(new ProgressBar())
                    .build();

            this.model = criteria.loadModel();
            this.predictor = model.newPredictor();
            getLogger().info("Command line classification model loaded successfully.");

        } catch (Exception e) {
            getLogger().error("Failed to load command line classification model.", e);
            this.predictor = null; // Ensure predictor is null on failure
            // Throwing here will prevent the processor from starting if the model fails to load
            throw new RuntimeException("Failed to initialize AI model", e);
        }
    }

    @OnUnscheduled
    public void closeModel() {
        getLogger().info("Closing command line classification model resources.");
        if (predictor != null) {
            predictor.close();
        }
        if (model != null) {
            model.close();
        }
        predictor = null;
        model = null;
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

        if (predictor == null) {
            getLogger().error("AI Model is not loaded, cannot process FlowFile {}", flowFile.getId());
            session.transfer(flowFile, REL_FAILURE);
            return;
        }

        final String commandAttributeName = context.getProperty(COMMAND_LINE_ATTRIBUTE).evaluateAttributeExpressions(flowFile).getValue();
        final String classificationAttributeName = context.getProperty(CLASSIFICATION_ATTRIBUTE_NAME).getValue();
        final String scoreAttributeName = context.getProperty(SCORE_ATTRIBUTE_NAME).getValue();
        final String maliciousLabel = context.getProperty(MALICIOUS_LABEL).getValue();


        final String commandLine = flowFile.getAttribute(commandAttributeName);

        if (StringUtils.isBlank(commandLine)) {
            getLogger().warn("Attribute '{}' is missing or empty for FlowFile {}, routing to failure.", commandAttributeName, flowFile.getId());
            session.transfer(flowFile, REL_FAILURE);
            return;
        }

        try {
            // *** Perform AI Inference ***
            Classifications classifications = predictor.predict(commandLine);

            // Get the top classification result
            Classifications.Classification topResult = classifications.best();
            String predictedLabel = topResult.getClassName();
            double score = topResult.getProbability();

            getLogger().debug("Command classification for FlowFile {} resulted in: Label='{}', Score={}",
                    flowFile.getId(), predictedLabel, score);

            // Add results as attributes
            Map<String, String> attributes = new HashMap<>();
            attributes.put(classificationAttributeName, predictedLabel);
            attributes.put(scoreAttributeName, String.format("%.4f", score)); // Format score
            flowFile = session.putAllAttributes(flowFile, attributes);

            // Route based on the configured malicious label
            if (maliciousLabel.equalsIgnoreCase(predictedLabel)) {
                session.transfer(flowFile, REL_MALICIOUS);
            } else {
                session.transfer(flowFile, REL_BENIGN);
            }

        } catch (TranslateException e) {
            getLogger().error("AI model prediction failed for FlowFile {}: {}", flowFile.getId(), e.getMessage(), e);
            session.transfer(flowFile, REL_FAILURE);
        } catch (Exception e) {
            getLogger().error("Unexpected error during command line classification for FlowFile {}: {}", flowFile.getId(), e.getMessage(), e);
            session.transfer(flowFile, REL_FAILURE);
        }
    }
}
