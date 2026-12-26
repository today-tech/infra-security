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

package infra.security.oauth2.client.web.client;

import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.Map;
import java.util.function.Consumer;

import infra.http.HttpRequest;
import infra.http.client.ClientHttpRequest;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.util.Assert;

/**
 * A strategy for resolving a {@link Authentication principal} from an intercepted request
 * using {@link ClientHttpRequest#getAttributes() attributes}.
 *
 * @author Steve Riesenberg
 */
public class RequestAttributePrincipalResolver implements OAuth2ClientHttpRequestInterceptor.PrincipalResolver {

  private static final String PRINCIPAL_ATTR_NAME = RequestAttributePrincipalResolver.class.getName()
          .concat(".principal");

  @Override
  public @Nullable Authentication resolve(HttpRequest request) {
    return (Authentication) request.getAttributes().get(PRINCIPAL_ATTR_NAME);
  }

  /**
   * Modifies the {@link ClientHttpRequest#getAttributes() attributes} to include the
   * {@link Authentication principal} to be used to look up the
   * {@link OAuth2AuthorizedClient}.
   *
   * @param principal the {@link Authentication principal} to be used to look up the
   * {@link OAuth2AuthorizedClient}
   * @return the {@link Consumer} to populate the attributes
   */
  public static Consumer<Map<String, Object>> principal(Authentication principal) {
    Assert.notNull(principal, "principal is required");
    return (attributes) -> attributes.put(PRINCIPAL_ATTR_NAME, principal);
  }

  /**
   * Modifies the {@link ClientHttpRequest#getAttributes() attributes} to include the
   * {@link Authentication principal} to be used to look up the
   * {@link OAuth2AuthorizedClient}.
   *
   * @param principalName the {@code principalName} to be used to look up the
   * {@link OAuth2AuthorizedClient}
   * @return the {@link Consumer} to populate the attributes
   */
  public static Consumer<Map<String, Object>> principal(String principalName) {
    Assert.hasText(principalName, "principalName cannot be empty");
    Authentication principal = createAuthentication(principalName);
    return (attributes) -> attributes.put(PRINCIPAL_ATTR_NAME, principal);
  }

  private static Authentication createAuthentication(String principalName) {
    return new AbstractAuthenticationToken(Collections.emptySet()) {
      @Override
      public Object getPrincipal() {
        return principalName;
      }

      @Override
      public @Nullable Object getCredentials() {
        return null;
      }
    };
  }

}
