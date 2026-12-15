package io.jenkins.plugins.jwt.auth.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RoutingPathTest {
    @Test
    void exactPolicyMatchesTheDecodedRouteWithItsContextPath() {
        Issuer issuer = new Issuer();
        issuer.setProtectedPaths("/jenkins/job/example/build");
        issuer.setRequireBearer(true);

        assertTrue(issuer.matchesPath("/jenkins/job/example/build"));
        assertTrue(issuer.matchesPath("/jenkins/job/%65xample/build"));
        assertFalse(issuer.matchesPath("/job/example/build"));
        assertFalse(issuer.matchesPath("/jenkins/job/example/buildHistory"));
    }

    @Test
    void decodesUtf8OnceAndKeepsLiteralPlusSigns() {
        assertTrue(Issuer.matchesPath("/job/a+b/é/**", "/job/a+b/%C3%A9/api/json"));
        assertTrue(Issuer.matchesPath("/job/a+b/**", "/job/a%2Bb/api/json"));
        assertFalse(Issuer.matchesPath("/job/a b/**", "/job/a+b/api/json"));
        assertTrue(Issuer.matchesPath("/job/a b/**", "/job/a%20b/api/json"));
        assertFalse(Issuer.matchesPath("/job/example/build", "/job/%2565xample/build"));
    }

    @Test
    void policyAndMetadataUseTheSameRoute() {
        RoutingPath route = RoutingPath.from("/j%65nkins//job/%65xample/build", "/j%65nkins");
        assertEquals("/jenkins/job/example/build", route.full());
        assertEquals("/job/example/build", route.relative());
        assertEquals(new RoutingPath("/jenkins", "/"), RoutingPath.from("/jenkins", "/jenkins"));
        assertEquals(new RoutingPath("/mcp", "/mcp"), RoutingPath.from("/%6Dcp", ""));
        assertNull(RoutingPath.from("/jenkins-other/mcp", "/jenkins"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/%", "/%zz", "/%ff", "/%00", "/a%2Fb", "/a%5cb", "/a\\b", "/./b", "/%2e%2E/b"})
    void rejectsMalformedOrAmbiguousPaths(String uri) {
        assertNull(RoutingPath.from(uri, ""));
    }
}
