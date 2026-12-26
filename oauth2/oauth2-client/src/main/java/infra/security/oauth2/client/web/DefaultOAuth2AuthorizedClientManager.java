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

package infra.security.oauth2.client.web;

import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import infra.security.core.Authentication;
import infra.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import infra.security.oauth2.client.OAuth2AuthorizationContext;
import infra.security.oauth2.client.OAuth2AuthorizationFailureHandler;
import infra.security.oauth2.client.OAuth2AuthorizationSuccessHandler;
import infra.security.oauth2.client.OAuth2AuthorizeRequest;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.OAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import infra.security.oauth2.client.RemoveAuthorizedClientOAuth2AuthorizationFailureHandler;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.core.OAuth2AuthorizationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.util.Assert;
import infra.util.CollectionUtils;
import infra.util.StringUtils;
import infra.web.HttpExchangeHolder;
import infra.web.ServerHttpExchange;

/**
 * The default implementation of an {@link OAuth2AuthorizedClientManager} for use within
 * the context of a {@code ServerHttpExchange}.
 *
 * <p>
 * (When operating <em>outside</em> of the context of a {@code ServerHttpExchange}, use
 * {@link AuthorizedClientServiceOAuth2AuthorizedClientManager} instead.)
 *
 * <h2>Authorized Client Persistence</h2>
 *
 * <p>
 * This manager utilizes an {@link OAuth2AuthorizedClientRepository} to persist
 * {@link OAuth2AuthorizedClient}s.
 *
 * <p>
 * By default, when an authorization attempt succeeds, the {@link OAuth2AuthorizedClient}
 * will be saved in the {@link OAuth2AuthorizedClientRepository}. This functionality can
 * be changed by configuring a custom {@link OAuth2AuthorizationSuccessHandler} via
 * {@link #setAuthorizationSuccessHandler(OAuth2AuthorizationSuccessHandler)}.
 *
 * <p>
 * By default, when an authorization attempt fails due to an
 * {@value OAuth2ErrorCodes#INVALID_GRANT} error, the previously saved
 * {@link OAuth2AuthorizedClient} will be removed from the
 * {@link OAuth2AuthorizedClientRepository}. (The {@value OAuth2ErrorCodes#INVALID_GRANT}
 * error can occur when a refresh token that is no longer valid is used to retrieve a new
 * access token.) This functionality can be changed by configuring a custom
 * {@link OAuth2AuthorizationFailureHandler} via
 * {@link #setAuthorizationFailureHandler(OAuth2AuthorizationFailureHandler)}.
 *
 * @author Joe Grandja
 * @see OAuth2AuthorizedClientManager
 * @see OAuth2AuthorizedClientProvider
 * @see OAuth2AuthorizationSuccessHandler
 * @see OAuth2AuthorizationFailureHandler
 */
public final class DefaultOAuth2AuthorizedClientManager implements OAuth2AuthorizedClientManager {

  // @formatter:off
	private static final OAuth2AuthorizedClientProvider DEFAULT_AUTHORIZED_CLIENT_PROVIDER = OAuth2AuthorizedClientProviderBuilder.builder()
			.authorizationCode()
			.refreshToken()
			.clientCredentials()
			.build();
	// @formatter:on

  private final ClientRegistrationRepository clientRegistrationRepository;

  private final OAuth2AuthorizedClientRepository authorizedClientRepository;

  private OAuth2AuthorizedClientProvider authorizedClientProvider;

  private Function<OAuth2AuthorizeRequest, Map<String, Object>> contextAttributesMapper;

  private OAuth2AuthorizationSuccessHandler authorizationSuccessHandler;

  private OAuth2AuthorizationFailureHandler authorizationFailureHandler;

  /**
   * Constructs a {@code DefaultOAuth2AuthorizedClientManager} using the provided
   * parameters.
   *
   * @param clientRegistrationRepository the repository of client registrations
   * @param authorizedClientRepository the repository of authorized clients
   */
  public DefaultOAuth2AuthorizedClientManager(ClientRegistrationRepository clientRegistrationRepository,
          OAuth2AuthorizedClientRepository authorizedClientRepository) {
    Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository is required");
    Assert.notNull(authorizedClientRepository, "authorizedClientRepository is required");
    this.clientRegistrationRepository = clientRegistrationRepository;
    this.authorizedClientRepository = authorizedClientRepository;
    this.authorizedClientProvider = DEFAULT_AUTHORIZED_CLIENT_PROVIDER;
    this.contextAttributesMapper = new DefaultContextAttributesMapper();
    this.authorizationSuccessHandler = (authorizedClient, principal, attributes) -> {
      ServerHttpExchange request = (ServerHttpExchange) attributes.get(ServerHttpExchange.class.getName());
      Assert.notNull(request, "ServerHttpExchange is required");
      authorizedClientRepository.saveAuthorizedClient(authorizedClient, principal, request);
    };
    this.authorizationFailureHandler = new RemoveAuthorizedClientOAuth2AuthorizationFailureHandler((clientRegistrationId, principal, attributes) -> {
      ServerHttpExchange request = (ServerHttpExchange) attributes.get(ServerHttpExchange.class.getName());
      Assert.notNull(request, "ServerHttpExchange is required");
      authorizedClientRepository.removeAuthorizedClient(clientRegistrationId, principal, request);
    });
  }

  @Override
  public @Nullable OAuth2AuthorizedClient authorize(OAuth2AuthorizeRequest authorizeRequest) {
    Assert.notNull(authorizeRequest, "authorizeRequest is required");
    String clientRegistrationId = authorizeRequest.getClientRegistrationId();
    OAuth2AuthorizedClient authorizedClient = authorizeRequest.getAuthorizedClient();
    Authentication principal = authorizeRequest.getPrincipal();
    ServerHttpExchange context = getRequestOrDefault(authorizeRequest.getAttributes());
    Assert.isTrue(context != null, "context is required");
    OAuth2AuthorizationContext.Builder contextBuilder;
    if (authorizedClient != null) {
      contextBuilder = OAuth2AuthorizationContext.withAuthorizedClient(authorizedClient);
    }
    else {
      authorizedClient = authorizedClientRepository.loadAuthorizedClient(clientRegistrationId, principal, context);
      if (authorizedClient != null) {
        contextBuilder = OAuth2AuthorizationContext.withAuthorizedClient(authorizedClient);
      }
      else {
        ClientRegistration clientRegistration = clientRegistrationRepository.findByRegistrationId(clientRegistrationId);
        if (clientRegistration == null) {
          throw new IllegalArgumentException("Could not find ClientRegistration with id '" + clientRegistrationId + "'");
        }
        contextBuilder = OAuth2AuthorizationContext.withClientRegistration(clientRegistration);
      }
    }
    OAuth2AuthorizationContext authorizationContext = contextBuilder.principal(principal).attributes(attributes -> {
              Map<String, Object> contextAttributes = this.contextAttributesMapper.apply(authorizeRequest);
              if (CollectionUtils.isNotEmpty(contextAttributes)) {
                attributes.putAll(contextAttributes);
              }
            })
            .build();
    try {
      authorizedClient = this.authorizedClientProvider.authorize(authorizationContext);
    }
    catch (OAuth2AuthorizationException ex) {
      this.authorizationFailureHandler.onAuthorizationFailure(ex, principal, createAttributes(context));
      throw ex;
    }
    if (authorizedClient != null) {
      this.authorizationSuccessHandler.onAuthorizationSuccess(authorizedClient, principal, createAttributes(context));
    }
    else {
      // In the case of re-authorization, the returned `authorizedClient` may be
      // null if re-authorization is not supported.
      // For these cases, return the provided
      // `authorizationContext.authorizedClient`.
      if (authorizationContext.getAuthorizedClient() != null) {
        return authorizationContext.getAuthorizedClient();
      }
    }
    return authorizedClient;
  }

  private static Map<String, Object> createAttributes(ServerHttpExchange context) {
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(ServerHttpExchange.class.getName(), context);
    return attributes;
  }

  private static @Nullable ServerHttpExchange getRequestOrDefault(Map<String, Object> attributes) {
    ServerHttpExchange context = (ServerHttpExchange) attributes.get(ServerHttpExchange.class.getName());
    if (context == null) {
      return HttpExchangeHolder.current();
    }
    return context;
  }

  /**
   * Sets the {@link OAuth2AuthorizedClientProvider} used for authorizing (or
   * re-authorizing) an OAuth 2.0 Client.
   *
   * @param authorizedClientProvider the {@link OAuth2AuthorizedClientProvider} used for
   * authorizing (or re-authorizing) an OAuth 2.0 Client
   */
  public void setAuthorizedClientProvider(OAuth2AuthorizedClientProvider authorizedClientProvider) {
    Assert.notNull(authorizedClientProvider, "authorizedClientProvider is required");
    this.authorizedClientProvider = authorizedClientProvider;
  }

  /**
   * Sets the {@code Function} used for mapping attribute(s) from the
   * {@link OAuth2AuthorizeRequest} to a {@code Map} of attributes to be associated to
   * the {@link OAuth2AuthorizationContext#getAttributes() authorization context}.
   *
   * @param contextAttributesMapper the {@code Function} used for supplying the
   * {@code Map} of attributes to the {@link OAuth2AuthorizationContext#getAttributes()
   * authorization context}
   */
  public void setContextAttributesMapper(Function<OAuth2AuthorizeRequest, Map<String, Object>> contextAttributesMapper) {
    Assert.notNull(contextAttributesMapper, "contextAttributesMapper is required");
    this.contextAttributesMapper = contextAttributesMapper;
  }

  /**
   * Sets the {@link OAuth2AuthorizationSuccessHandler} that handles successful
   * authorizations.
   *
   * <p>
   * The default saves {@link OAuth2AuthorizedClient}s in the
   * {@link OAuth2AuthorizedClientRepository}.
   *
   * @param authorizationSuccessHandler the {@link OAuth2AuthorizationSuccessHandler}
   * that handles successful authorizations
   */
  public void setAuthorizationSuccessHandler(OAuth2AuthorizationSuccessHandler authorizationSuccessHandler) {
    Assert.notNull(authorizationSuccessHandler, "authorizationSuccessHandler is required");
    this.authorizationSuccessHandler = authorizationSuccessHandler;
  }

  /**
   * Sets the {@link OAuth2AuthorizationFailureHandler} that handles authorization
   * failures.
   *
   * <p>
   * A {@link RemoveAuthorizedClientOAuth2AuthorizationFailureHandler} is used by
   * default.
   *
   * @param authorizationFailureHandler the {@link OAuth2AuthorizationFailureHandler}
   * that handles authorization failures
   * @see RemoveAuthorizedClientOAuth2AuthorizationFailureHandler
   */
  public void setAuthorizationFailureHandler(OAuth2AuthorizationFailureHandler authorizationFailureHandler) {
    Assert.notNull(authorizationFailureHandler, "authorizationFailureHandler is required");
    this.authorizationFailureHandler = authorizationFailureHandler;
  }

  /**
   * The default implementation of the {@link #setContextAttributesMapper(Function)
   * contextAttributesMapper}.
   */
  public static class DefaultContextAttributesMapper implements Function<OAuth2AuthorizeRequest, Map<String, Object>> {

    @Override
    public Map<String, Object> apply(OAuth2AuthorizeRequest authorizeRequest) {
      Map<String, Object> contextAttributes = Collections.emptyMap();
      ServerHttpExchange context = getRequestOrDefault(authorizeRequest.getAttributes());
      if (context != null) {
        String scope = context.getParameter(OAuth2ParameterNames.SCOPE);
        if (StringUtils.hasText(scope)) {
          contextAttributes = new HashMap<>();
          contextAttributes.put(OAuth2AuthorizationContext.REQUEST_SCOPE_ATTRIBUTE_NAME,
                  StringUtils.delimitedListToStringArray(scope, " "));
        }
      }
      return contextAttributes;
    }

  }

}
