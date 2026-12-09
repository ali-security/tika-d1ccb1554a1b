/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import javax.xml.namespace.QName;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

import org.apache.tika.detect.XmlRootExtractor;
import org.apache.tika.sax.ToTextContentHandler;
import org.junit.After;
import org.junit.Test;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Tests that the parsers handed out by {@link XMLReaderUtils} limit
 * entity expansions (CVE-2018-11761) and do not load external
 * entities or DTDs (CVE-2018-11796, and CVE-2025-66516 for StAX).
 */
public class XMLReaderUtilsTest {

    private static final String XML_DECL = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

    //"billion laughs": 10^18 expansions if nothing stops the parser
    private static final String ENTITY_EXPANSION_BOMB =
            "<!DOCTYPE kaboom [ " +
                    "<!ENTITY a \"1234567890\" > " +
                    "<!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\" >" +
                    "<!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\" > " +
                    "<!ENTITY d \"&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;\" > " +
                    "<!ENTITY e \"&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;\" > " +
                    "<!ENTITY f \"&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;\" > " +
                    "<!ENTITY g \"&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;\" > " +
                    "<!ENTITY h \"&g;&g;&g;&g;&g;&g;&g;&g;&g;&g;\" > " +
                    "<!ENTITY i \"&h;&h;&h;&h;&h;&h;&h;&h;&h;&h;\" > " +
                    "<!ENTITY j \"&i;&i;&i;&i;&i;&i;&i;&i;&i;&i;\" > " +
                    "<!ENTITY k \"&j;&j;&j;&j;&j;&j;&j;&j;&j;&j;\" > " +
                    "<!ENTITY l \"&k;&k;&k;&k;&k;&k;&k;&k;&k;&k;\" > " +
                    "<!ENTITY m \"&l;&l;&l;&l;&l;&l;&l;&l;&l;&l;\" > " +
                    "<!ENTITY n \"&m;&m;&m;&m;&m;&m;&m;&m;&m;&m;\" > " +
                    "<!ENTITY o \"&n;&n;&n;&n;&n;&n;&n;&n;&n;&n;\" > " +
                    "<!ENTITY p \"&o;&o;&o;&o;&o;&o;&o;&o;&o;&o;\" > " +
                    "<!ENTITY q \"&p;&p;&p;&p;&p;&p;&p;&p;&p;&p;\" > " +
                    "<!ENTITY r \"&q;&q;&q;&q;&q;&q;&q;&q;&q;&q;\" > " +
                    "<!ENTITY s \"&r;&r;&r;&r;&r;&r;&r;&r;&r;&r;\" > " +
                    "]> ";

    //111 entity expansions producing 1000 characters: well within the
    //JDK (64000) and Xerces (100000) defaults, but above Tika's limit
    private static final String NESTED_ENTITIES =
            "<!DOCTYPE kaboom [ " +
                    "<!ENTITY a \"1234567890\" > " +
                    "<!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\" >" +
                    "<!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\" > " +
                    "]> ";

    private static final String BOMB_IN_CONTENT =
            XML_DECL + ENTITY_EXPANSION_BOMB + "<kaboom>&s;</kaboom>";

    private static final String NESTED_IN_CONTENT =
            XML_DECL + NESTED_ENTITIES + "<kaboom>&c;</kaboom>";

    //if the parser tried to load either of these, parsing would fail
    private static final String EXTERNAL_DTD =
            "<!DOCTYPE kaboom SYSTEM \"file:///couldnt_possibly_exist\">";

    private static final String EXTERNAL_PARAMETER_ENTITY =
            "<!DOCTYPE kaboom [ <!ENTITY % xxe SYSTEM \"file:///couldnt_possibly_exist\"> %xxe; ]>";

    private static final String SECRET = "tika-xxe-secret-contents";

    @After
    public void resetMaxEntityExpansions() {
        XMLReaderUtils.setMaxEntityExpansions(20);
    }

    @Test(timeout = 20000)
    public void testSAXParserEntityExpansionBomb() throws Exception {
        assertSAXLimit(BOMB_IN_CONTENT);
    }

    @Test(timeout = 20000)
    public void testSAXParserLimitsEntityExpansions() throws Exception {
        assertSAXLimit(NESTED_IN_CONTENT);
    }

    @Test(timeout = 20000)
    public void testXMLReaderLimitsEntityExpansions() throws Exception {
        for (String xml : new String[]{BOMB_IN_CONTENT, NESTED_IN_CONTENT}) {
            XMLReader reader = XMLReaderUtils.getXMLReader();
            reader.setContentHandler(new DefaultHandler());
            try {
                reader.parse(new InputSource(stream(xml)));
                fail("entity expansions should have been limited");
            } catch (SAXException e) {
                assertEntityExpansionLimit(e);
            }
        }
    }

    @Test(timeout = 20000)
    public void testDocumentBuilderEntityExpansionBomb() throws Exception {
        assertDOMLimit(BOMB_IN_CONTENT);
    }

    @Test(timeout = 20000)
    public void testDocumentBuilderLimitsEntityExpansions() throws Exception {
        assertDOMLimit(NESTED_IN_CONTENT);
    }

    @Test(timeout = 20000)
    public void testStAXEntityExpansionBomb() throws Exception {
        assertStAXLimit(BOMB_IN_CONTENT);
    }

    @Test(timeout = 20000)
    public void testStAXLimitsEntityExpansions() throws Exception {
        assertStAXLimit(NESTED_IN_CONTENT);
    }

    @Test(timeout = 20000)
    public void testRootExtractorLimitsEntityExpansions() throws Exception {
        XmlRootExtractor extractor = new XmlRootExtractor();
        //sanity check: the root of a document without expansions is found
        assertEquals(new QName("", "kaboom"), extractor.extractRootElement(
                (XML_DECL + "<kaboom attr=\"x\"/>").getBytes(StandardCharsets.UTF_8)));
        //entity references in the root's attributes are expanded before the root is reported
        assertNull(extractor.extractRootElement(
                (XML_DECL + ENTITY_EXPANSION_BOMB + "<kaboom attr=\"&s;\"/>")
                        .getBytes(StandardCharsets.UTF_8)));
        assertNull(extractor.extractRootElement(
                (XML_DECL + NESTED_ENTITIES + "<kaboom attr=\"&c;\"/>")
                        .getBytes(StandardCharsets.UTF_8)));
    }

    @Test(timeout = 20000)
    public void testSetMaxEntityExpansions() throws Exception {
        XMLReaderUtils.setMaxEntityExpansions(1000);

        CharCountingHandler handler = new CharCountingHandler();
        XMLReaderUtils.getSAXParser().parse(stream(NESTED_IN_CONTENT), handler);
        assertEquals(1000, handler.count);

        assertNotNull(XMLReaderUtils.getDocumentBuilder().parse(stream(NESTED_IN_CONTENT)));

        //StAX does not process DTDs at all, so it never expands the entities (CVE-2025-66516)
        assertStAXLimit(NESTED_IN_CONTENT);

        //the billion laughs still exceed the raised limit
        assertSAXLimit(BOMB_IN_CONTENT);
        assertDOMLimit(BOMB_IN_CONTENT);
        assertStAXLimit(BOMB_IN_CONTENT);
    }

    @Test(timeout = 20000)
    public void testSAXParserDoesNotLoadExternalDTDs() throws Exception {
        //plain handler: no OfflineContentHandler, no EntityResolver
        for (String doctype : new String[]{EXTERNAL_DTD, EXTERNAL_PARAMETER_ENTITY}) {
            XMLReaderUtils.getSAXParser().parse(
                    stream(XML_DECL + doctype + "<kaboom>blah</kaboom>"), new DefaultHandler());
        }
    }

    @Test(timeout = 20000)
    public void testSAXParserDoesNotResolveExternalEntities() throws Exception {
        String secret = "tika-xxe-secret-contents";
        Path secretFile = Files.createTempFile("tika-xxe-", ".txt");
        try {
            Files.write(secretFile, secret.getBytes(StandardCharsets.UTF_8));
            String xml = XML_DECL +
                    "<!DOCTYPE kaboom [ <!ENTITY xxe SYSTEM \"" + secretFile.toUri() + "\"> ]>" +
                    "<kaboom>blah&xxe;</kaboom>";
            //plain handler: no OfflineContentHandler, no EntityResolver
            ToTextContentHandler handler = new ToTextContentHandler();
            XMLReaderUtils.getSAXParser().parse(stream(xml), handler);
            assertTrue(handler.toString().contains("blah"));
            assertFalse("external entity was resolved", handler.toString().contains(secret));
        } finally {
            Files.delete(secretFile);
        }
    }

    @Test(timeout = 20000)
    public void testStAXDoesNotLoadExternalDTDs() throws Exception {
        //CVE-2025-66516: the JDK's StAX parser ignored the String returned by the
        //entity resolver and fetched external DTDs and parameter entities itself
        for (String doctype : new String[]{EXTERNAL_DTD, EXTERNAL_PARAMETER_ENTITY}) {
            assertEquals("blah", staxText(XML_DECL + doctype + "<kaboom>blah</kaboom>"));
        }
    }

    @Test(timeout = 20000)
    public void testStAXDoesNotResolveExternalEntities() throws Exception {
        //CVE-2025-66516: XXE via the StAX parser (e.g. the XFA in a PDF)
        Path secretFile = Files.createTempFile("tika-xxe-", ".txt");
        Path dtdFile = Files.createTempFile("tika-xxe-", ".dtd");
        try {
            Files.write(secretFile, SECRET.getBytes(StandardCharsets.UTF_8));
            Files.write(dtdFile, ("<!ENTITY xxe SYSTEM \"" + secretFile.toUri() + "\">")
                    .getBytes(StandardCharsets.UTF_8));
            String[] doctypes = new String[]{
                    //external general entity
                    "<!DOCTYPE kaboom [ <!ENTITY xxe SYSTEM \"" + secretFile.toUri() + "\"> ]>",
                    //the entity is declared in an external DTD
                    "<!DOCTYPE kaboom SYSTEM \"" + dtdFile.toUri() + "\">",
                    //the entity is declared in an external parameter entity
                    "<!DOCTYPE kaboom [ <!ENTITY % ext SYSTEM \"" + dtdFile.toUri() + "\"> %ext; ]>"
            };
            for (String doctype : doctypes) {
                String xml = XML_DECL + doctype + "<kaboom>blah&xxe;</kaboom>";
                String text;
                try {
                    text = staxText(xml);
                } catch (XMLStreamException e) {
                    //without DTD processing the entity is undeclared
                    text = String.valueOf(e.getMessage());
                }
                assertFalse("external entity was resolved: " + doctype, text.contains(SECRET));
            }
        } finally {
            Files.delete(secretFile);
            Files.delete(dtdFile);
        }
    }

    private static void assertSAXLimit(String xml) throws Exception {
        try {
            XMLReaderUtils.getSAXParser().parse(stream(xml), new DefaultHandler());
            fail("entity expansions should have been limited");
        } catch (SAXException e) {
            assertEntityExpansionLimit(e);
        }
    }

    private static void assertDOMLimit(String xml) throws Exception {
        try {
            XMLReaderUtils.getDocumentBuilder().parse(stream(xml));
            fail("entity expansions should have been limited");
        } catch (SAXException e) {
            assertEntityExpansionLimit(e);
        }
    }

    private static void assertStAXLimit(String xml) throws Exception {
        XMLStreamReader reader = XMLReaderUtils.getXMLInputFactory().createXMLStreamReader(stream(xml));
        try {
            while (reader.hasNext()) {
                reader.next();
            }
            fail("entity expansions should have been limited");
        } catch (XMLStreamException e) {
            assertEntitiesNotExpanded(e);
        } finally {
            reader.close();
        }
    }

    //StAX does not process DTDs (CVE-2025-66516), so the entities are undeclared;
    //a StAX implementation that still reads the DTD must stop at the expansion limit
    private static void assertEntitiesNotExpanded(Exception e) {
        String msg = e.getMessage();
        String lc = msg == null ? "" : msg.toLowerCase(Locale.ROOT);
        assertTrue("expected an undeclared entity or entity expansion limit error, got: " + msg,
                lc.contains("entity expansion") || lc.contains("not declared") ||
                        lc.contains("undeclared"));
    }

    private static String staxText(String xml) throws XMLStreamException {
        StringBuilder text = new StringBuilder();
        XMLStreamReader reader = XMLReaderUtils.getXMLInputFactory().createXMLStreamReader(stream(xml));
        try {
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA) {
                    text.append(reader.getText());
                }
            }
        } finally {
            reader.close();
        }
        return text.toString();
    }

    private static void assertEntityExpansionLimit(Exception e) {
        String msg = e.getMessage();
        assertTrue("expected an entity expansion limit error, got: " + msg,
                msg != null && msg.toLowerCase(Locale.ROOT).contains("entity expansion"));
    }

    private static InputStream stream(String xml) {
        return new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8));
    }

    private static class CharCountingHandler extends DefaultHandler {
        private int count = 0;

        @Override
        public void characters(char[] ch, int start, int length) {
            count += length;
        }
    }
}
