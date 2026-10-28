// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: LGPL-3.0-or-later

package pro.javacard.gp.ng;

import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.core.JsonParser;
import tools.jackson.core.json.JsonReadFeature;
import tools.jackson.databind.*;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.module.SimpleModule;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;
import tools.jackson.dataformat.cbor.CBORMapper;
import org.bouncycastle.util.encoders.DecoderException;
import org.bouncycastle.util.encoders.Hex;
import pro.javacard.gp.GPUtils;

import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

public class APDUParsers {
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");

    static final ObjectMapper cbor;

    static final ObjectMapper json;

    public static final ObjectWriter pretty;

    static {
        // When using strings, have hex instead of b64
        final var hexModule = new SimpleModule();
        hexModule.addSerializer(byte[].class, new BytesAsHexSerializer());
        hexModule.addDeserializer(byte[].class, new BytesAsHexDeserializer());

        json = JsonMapper.builder().addModule(hexModule)
                .enable(JsonReadFeature.ALLOW_UNQUOTED_PROPERTY_NAMES, JsonReadFeature.ALLOW_JAVA_COMMENTS, JsonReadFeature.ALLOW_YAML_COMMENTS,
                        JsonReadFeature.ALLOW_SINGLE_QUOTES, JsonReadFeature.ALLOW_TRAILING_COMMA)
                .build();

        pretty = json.writerWithDefaultPrettyPrinter();

        // TODO: make it fail on trailing bytes
        cbor = new CBORMapper();
    }

    public static class BytesAsHexDeserializer extends ValueDeserializer<byte[]> {
        @Override
        public byte[] deserialize(final JsonParser jsonParser, final DeserializationContext deserializationContext) {
            return Hex.decode(jsonParser.getValueAsString());
        }
    }

    public static class BytesAsHexSerializer extends ValueSerializer<byte[]> {

        @Override
        public void serialize(final byte[] bytes, final JsonGenerator jsonGenerator, final SerializationContext serializationContext) {
            jsonGenerator.writeString(Hex.toHexString(bytes));
        }
    }

    // Recursive and makes a copy of the node
    public static JsonNode hexify(final JsonNode node) {
        return hexify_(node.deepCopy());
    }

    public static String pretty(Object o) {
        if (o instanceof JsonNode node) {
            o = hexify(node);
        }
        if (o instanceof byte[] bytes) {
            o = hexify(cbor.readTree(bytes));
        }
        return pretty.writeValueAsString(o);
    }

    // Jackson normally uses base64 for binary. We like hex in visual instead. Can't have a BinaryNode serializer in Jackson, thus do deep copy and hexify
    static JsonNode hexify_(final JsonNode node) {
        if (node.isArray()) {
            final var hexified = json.createArrayNode();
            node.forEach(e -> hexified.add(hexify_(e)));
            return hexified;
        } else if (node.isObject()) {
            final var obj = (ObjectNode) node;
            obj.propertyNames().forEach(fn -> obj.set(fn, hexify_(obj.get(fn))));
            return obj;
        } else if (node.isBinary()) {
            return new StringNode(Hex.toHexString(node.binaryValue()));
        }
        return node;
    }

    static String hex_cleanup(String s) {
        // Delete: " ", ":", "0x"
        return s.replaceAll("(\\s+|0x|0X|:)", "");
    }

    static byte[] validate(final byte[] apdu) {
        return new CommandAPDU(apdu).getBytes();
    }

    public static void print_response(ResponseAPDU r) {
        if (r.getSW() == 0x9000 && r.getData().length > 0) {
            System.out.println(visualize_structure(r.getData()));
        }
    }

    public static String visualize_structure(final byte[] b) {
        // Try CBOR
        try {
            final var json = cbor.readTree(b);
            // Only if it's an array or object
            if (json.isArray() || json.isObject()) {
                return "# CBOR: " + pretty(json);
            }
        } catch (JacksonException e) {
            // Not CBOR
        }

        // Try TLV
        try {
            final var tlv = GPUtils.visualize_tlv(b);
            return String.join("\n", tlv);
        } catch (IllegalArgumentException e) {
            // Do nothing
        }

        // HEX fallback
        return Hex.toHexString(b);
    }

    public static byte[] stringToAPDU(String s) {
        Objects.requireNonNull(s);

        s = s.trim();

        if (s.length() == 0) {
            throw new IllegalArgumentException("Empty APDU string");
        }

        try {
            // If curly strings, parse as payload and dump into compact CBOR
            final var curly = s.indexOf('{');
            if (curly > 0) {
                final var header = Hex.decode(hex_cleanup(s.substring(0, curly)));
                if (header.length == 4) {
                    final var j = json.readTree(s.substring(curly));
                    final var c = cbor.writeValueAsBytes(j);
                    return validate(GPUtils.concatenate(header, new byte[] { (byte) (c.length & 0xFF) }, c));
                }
            } else {
                // If it works as valid APDU - great.
                try {
                    return validate(Hex.decode(hex_cleanup(s)));
                } catch (IllegalArgumentException | DecoderException e) {
                    // Otherwise support giving header and payload separated by space and fill payload length in automagically
                    // Trailing empty strings are not relevant here
                    final var pieces = WHITESPACE.split(s);
                    if (pieces.length == 2) {
                        final byte[][] pcs = new byte[2][];
                        pcs[0] = Hex.decode(hex_cleanup(pieces[0]));
                        pcs[1] = Hex.decode(hex_cleanup(pieces[1]));
                        if (pcs[0].length == 4) {
                            return validate(GPUtils.concatenate(pcs[0], new byte[] { (byte) (pcs[1].length & 0xFF) }, pcs[1]));
                        }
                    }
                }
            }
        } catch (JacksonException e) {
            throw new IllegalArgumentException("Could not parse \"%s\": %s".formatted(s, e.getMessage()), e);
        }
        throw new IllegalArgumentException("Don't know how to handle \"%s\"".formatted(s));
    }
}
