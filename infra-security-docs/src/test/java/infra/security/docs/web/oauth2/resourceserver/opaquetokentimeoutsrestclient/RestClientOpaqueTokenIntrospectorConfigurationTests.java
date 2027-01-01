/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.docs.web.oauth2.resourceserver.opaquetokentimeoutsrestclient;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import infra.http.HttpHeaders;
import infra.http.MediaType;
import infra.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import infra.security.oauth2.core.OAuth2TokenIntrospectionClaimNames;
import infra.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import infra.security.oauth2.server.resource.introspection.RestClientOpaqueTokenIntrospector;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link RestClientOpaqueTokenIntrospectorConfiguration} sample snippets.
 */
class RestClientOpaqueTokenIntrospectorConfigurationTests {

  private static final String CLIENT_ID = "client";

  private static final String CLIENT_SECRET = "secret";

  private static final String ACTIVE_RESPONSE = """
          {
            "active": true,
            "sub": "Z5O3upPC88QrAjx00dis",
            "scope": "read write",
            "exp": 1419356238,
            "iat": 1419350238
          }
          """;

  @Test
  void introspectorWhenBuilderThenIntrospectsSuccessfully() throws Exception {
    try (MockWebServer server = new MockWebServer()) {
      server.setDispatcher(requiresAuth(CLIENT_ID, CLIENT_SECRET, ACTIVE_RESPONSE));
      String introspectionUri = server.url("/introspect").toString();
      OpaqueTokenIntrospector introspector = RestClientOpaqueTokenIntrospector
              .withIntrospectionUri(introspectionUri)
              .clientId(CLIENT_ID)
              .clientSecret(CLIENT_SECRET)
              .build();
      OAuth2AuthenticatedPrincipal principal = introspector.introspect("token");
      assertThat(principal.getAttributes()).isNotNull()
              .containsEntry(OAuth2TokenIntrospectionClaimNames.ACTIVE, true)
              .containsEntry(OAuth2TokenIntrospectionClaimNames.SUB, "Z5O3upPC88QrAjx00dis")
              .containsEntry(OAuth2TokenIntrospectionClaimNames.EXP, Instant.ofEpochSecond(1419356238));
      assertThat((List<String>) principal.getAttribute(OAuth2TokenIntrospectionClaimNames.SCOPE))
              .isEqualTo(Arrays.asList("read", "write"));
    }
  }

  @Test
  void introspectorWithTimeoutsWhenCustomRestClientThenIntrospectsSuccessfully() throws Exception {
    try (MockWebServer server = new MockWebServer()) {
      server.setDispatcher(requiresAuth(CLIENT_ID, CLIENT_SECRET, ACTIVE_RESPONSE));
      String introspectionUri = server.url("/introspect").toString();
      OpaqueTokenIntrospector introspector = new RestClientOpaqueTokenIntrospectorConfiguration()
              .introspectorWithTimeouts(introspectionUri, CLIENT_ID, CLIENT_SECRET);
      OAuth2AuthenticatedPrincipal principal = introspector.introspect("token");
      assertThat(principal.getAttributes()).isNotNull()
              .containsEntry(OAuth2TokenIntrospectionClaimNames.ACTIVE, true)
              .containsEntry(OAuth2TokenIntrospectionClaimNames.SUB, "Z5O3upPC88QrAjx00dis");
    }
  }

  private static Dispatcher requiresAuth(String username, String password, String response) {
    return new Dispatcher() {
      @Override
      public MockResponse dispatch(RecordedRequest request) {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        return Optional.ofNullable(authorization)
                .filter((a) -> isAuthorized(authorization, username, password))
                .map((a) -> new MockResponse().setBody(response)
                        .setHeader(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE))
                .orElse(new MockResponse().setResponseCode(401));
      }
    };
  }

  private static boolean isAuthorized(String authorization, String username, String password) {
    String decoded = new String(Base64.getDecoder().decode(authorization.substring(6)));
    String[] values = decoded.split(":", 2);
    return values.length == 2 && username.equals(values[0]) && password.equals(values[1]);
  }

}
