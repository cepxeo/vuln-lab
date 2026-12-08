package com.harborline.partnerapi;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The policy registry (policies.xml, exported from the policy system). A
 * policy is found by what its holder knows: the surname and the policy number.
 */
@RestController
@RequestMapping("/api/v2/policies")
public class PoliciesController {
    private static final Document REGISTRY = load();

    private static Document load() {
        try (InputStream source = PoliciesController.class.getResourceAsStream("/policies.xml")) {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            return factory.newDocumentBuilder().parse(source);
        } catch (Exception failed) {
            throw new IllegalStateException("the policy registry could not be read", failed);
        }
    }

    private static String child(Element element, String name) {
        NodeList found = element.getElementsByTagName(name);
        return found.getLength() == 0 ? "" : found.item(0).getTextContent();
    }

    @GetMapping("/lookup")
    public Map<String, Object> lookup(@RequestParam(defaultValue = "") String holder,
                                      @RequestParam(defaultValue = "") String number, HttpServletRequest request) {
        Tokens.Caller caller = ClaimsController.caller(request);
        if (!caller.has(ApiFilters.CUSTOMER) && !caller.has(ApiFilters.ADJUSTER)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "a ClaimDesk account is needed");
        }
        if (holder.isBlank() || number.isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "holder and number are needed");
        }
        // PA6: both values are put into the XPath expression as they came. A
        // quote in "number" ends the string, and "or" then matches every policy.
        String expression = "/registry/policy[holder/surname='" + holder + "' and number='" + number + "']";
        NodeList found;
        try {
            found = (NodeList) XPathFactory.newInstance().newXPath().evaluate(expression, REGISTRY, XPathConstants.NODESET);
        } catch (XPathExpressionException unreadable) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "the lookup could not be read");
        }
        List<Map<String, Object>> policies = new ArrayList<>();
        for (int i = 0; i < found.getLength(); i++) {
            Element policy = (Element) found.item(i);
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("number", child(policy, "number"));
            view.put("product", child(policy, "product"));
            view.put("holder", child(policy, "given") + " " + child(policy, "surname"));
            view.put("status", child(policy, "status"));
            view.put("remarks", child(policy, "remarks"));
            policies.add(view);
        }
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("items", policies);
        return view;
    }
}
