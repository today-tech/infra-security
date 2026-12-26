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

package infra.security.oauth2.client;

import org.jspecify.annotations.Nullable;
import infra.util.Assert;
import infra.util.CollectionUtils;

import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.oauth2.client.registration.ClientRegistration;

/**
 * Represents a request the {@link OAuth2AuthorizedClientManager} uses to
 * {@link OAuth2AuthorizedClientManager#authorize(OAuth2AuthorizeRequest) authorize} (or
 * re-authorize) the {@link ClientRegistration client} identified by the provided
 * {@link #getClientRegistrationId() clientRegistrationId}.
 *
 * @author Joe Grandja
 * @see OAuth2AuthorizedClientManager
 */
public final class OAuth2AuthorizeRequest {

  private @Nullable String clientRegistrationId;

  private @Nullable OAuth2AuthorizedClient authorizedClient;

  private @Nullable Authentication principal;

  private @Nullable Map<String, Object> attributes;

  private OAuth2AuthorizeRequest() {
  }

  /**
   * Returns the identifier for the {@link ClientRegistration client registration}.
   *
   * @return the identifier for the client registration
   */
  public String getClientRegistrationId() {
    Assert.notNull(this.clientRegistrationId, "clientRegistrationId is required");
    return this.clientRegistrationId;
  }

  /**
   * Returns the {@link OAuth2AuthorizedClient authorized client} or {@code null} if it
   * was not provided.
   *
   * @return the {@link OAuth2AuthorizedClient} or {@code null} if it was not provided
   */
  public @Nullable OAuth2AuthorizedClient getAuthorizedClient() {
    return this.authorizedClient;
  }

  /**
   * Returns the {@code Principal} (to be) associated to the authorized client.
   *
   * @return the {@code Principal} (to be) associated to the authorized client
   */
  public Authentication getPrincipal() {
    Assert.notNull(this.principal, "principal is required");
    return this.principal;
  }

  /**
   * Returns the attributes associated to the request.
   *
   * @return a {@code Map} of the attributes associated to the request
   */
  public Map<String, Object> getAttributes() {
    Assert.notNull(this.attributes, "attributes is required");
    return this.attributes;
  }

  /**
   * Returns the value of an attribute associated to the request or {@code null} if not
   * available.
   *
   * @param name the name of the attribute
   * @param <T> the type of the attribute
   * @return the value of the attribute associated to the request
   */
  @SuppressWarnings("unchecked")
  public <T> @Nullable T getAttribute(String name) {
    return (T) this.getAttributes().get(name);
  }

  /**
   * Returns a new {@link Builder} initialized with the identifier for the
   * {@link ClientRegistration client registration}.
   *
   * @param clientRegistrationId the identifier for the {@link ClientRegistration client
   * registration}
   * @return the {@link Builder}
   */
  public static Builder withClientRegistrationId(String clientRegistrationId) {
    return new Builder(clientRegistrationId);
  }

  /**
   * Returns a new {@link Builder} initialized with the {@link OAuth2AuthorizedClient
   * authorized client}.
   *
   * @param authorizedClient the {@link OAuth2AuthorizedClient authorized client}
   * @return the {@link Builder}
   */
  public static Builder withAuthorizedClient(OAuth2AuthorizedClient authorizedClient) {
    return new Builder(authorizedClient);
  }

  /**
   * A builder for {@link OAuth2AuthorizeRequest}.
   */
  public static final class Builder {

    private @Nullable String clientRegistrationId;

    private @Nullable OAuth2AuthorizedClient authorizedClient;

    private @Nullable Authentication principal;

    private @Nullable Map<String, Object> attributes;

    private Builder(String clientRegistrationId) {
      Assert.hasText(clientRegistrationId, "clientRegistrationId cannot be empty");
      this.clientRegistrationId = clientRegistrationId;
    }

    private Builder(OAuth2AuthorizedClient authorizedClient) {
      Assert.notNull(authorizedClient, "authorizedClient is required");
      this.authorizedClient = authorizedClient;
    }

    /**
     * Sets the name of the {@code Principal} (to be) associated to the authorized
     * client.
     *
     * @param principalName the name of the {@code Principal} (to be) associated to
     * the authorized client
     * @return the {@link Builder}
     */
    public Builder principal(String principalName) {
      return principal(createAuthentication(principalName));
    }

    private static Authentication createAuthentication(final String principalName) {
      Assert.hasText(principalName, "principalName cannot be empty");
      return new AbstractAuthenticationToken((Collection<? extends GrantedAuthority>) null) {

        @Override
        public Object getCredentials() {
          return "";
        }

        @Override
        public Object getPrincipal() {
          return principalName;
        }

      };
    }

    /**
     * Sets the {@code Principal} (to be) associated to the authorized client.
     *
     * @param principal the {@code Principal} (to be) associated to the authorized
     * client
     * @return the {@link Builder}
     */
    public Builder principal(Authentication principal) {
      this.principal = principal;
      return this;
    }

    /**
     * Provides a {@link Consumer} access to the attributes associated to the request.
     *
     * @param attributesConsumer a {@link Consumer} of the attributes associated to
     * the request
     * @return the {@link Builder}
     */
    public Builder attributes(Consumer<Map<String, Object>> attributesConsumer) {
      if (this.attributes == null) {
        this.attributes = new HashMap<>();
      }
      attributesConsumer.accept(this.attributes);
      return this;
    }

    /**
     * Sets an attribute associated to the request.
     *
     * @param name the name of the attribute
     * @param value the value of the attribute
     * @return the {@link Builder}
     */
    public Builder attribute(String name, Object value) {
      if (this.attributes == null) {
        this.attributes = new HashMap<>();
      }
      this.attributes.put(name, value);
      return this;
    }

    /**
     * Builds a new {@link OAuth2AuthorizeRequest}.
     *
     * @return a {@link OAuth2AuthorizeRequest}
     */
    public OAuth2AuthorizeRequest build() {
      Assert.notNull(this.principal, "principal is required");
      OAuth2AuthorizeRequest authorizeRequest = new OAuth2AuthorizeRequest();
      if (this.authorizedClient != null) {
        authorizeRequest.clientRegistrationId = this.authorizedClient.getClientRegistration()
                .getRegistrationId();
        authorizeRequest.authorizedClient = this.authorizedClient;
      }
      else {
        authorizeRequest.clientRegistrationId = this.clientRegistrationId;
      }
      authorizeRequest.principal = this.principal;
      authorizeRequest.attributes = Collections.unmodifiableMap(CollectionUtils.isEmpty(this.attributes)
              ? Collections.emptyMap() : new LinkedHashMap<>(this.attributes));
      return authorizeRequest;
    }

  }

}
