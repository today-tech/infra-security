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

package infra.security.config.annotation.web.configurers.oauth2.server.authorization;

import infra.http.HttpMethod;
import infra.util.Assert;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationProvider;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.oidc.OidcIdToken;
import infra.security.oauth2.core.oidc.OidcUserInfo;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationProvider;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.web.OidcUserInfoEndpointFilter;
import infra.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import infra.security.web.access.intercept.AuthorizationFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.DelegatingAuthenticationConverter;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.OrRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

/**
 * Configurer for OpenID Connect 1.0 UserInfo Endpoint.
 *
 * @author Steve Riesenberg
 * @author Daniel Garnier-Moiroux
 * @see OidcConfigurer#userInfoEndpoint
 * @see OidcUserInfoEndpointFilter
 */
public final class OidcUserInfoEndpointConfigurer extends AbstractOAuth2Configurer {

  private RequestMatcher requestMatcher;

  private final List<AuthenticationConverter> userInfoRequestConverters = new ArrayList<>();

  private Consumer<List<AuthenticationConverter>> userInfoRequestConvertersConsumer = (userInfoRequestConverters) -> {
  };

  private final List<AuthenticationProvider> authenticationProviders = new ArrayList<>();

  private Consumer<List<AuthenticationProvider>> authenticationProvidersConsumer = (authenticationProviders) -> {
  };

  private AuthenticationSuccessHandler userInfoResponseHandler;

  private AuthenticationFailureHandler errorResponseHandler;

  private Function<OidcUserInfoAuthenticationContext, OidcUserInfo> userInfoMapper;

  /**
   * Restrict for internal use only.
   *
   * @param objectPostProcessor an {@code ObjectPostProcessor}
   */
  OidcUserInfoEndpointConfigurer(ObjectPostProcessor<Object> objectPostProcessor) {
    super(objectPostProcessor);
  }

  /**
   * Adds an {@link AuthenticationConverter} used when attempting to extract an UserInfo
   * Request from {@link ServerHttpExchange} to an instance of
   * {@link OidcUserInfoAuthenticationToken} used for authenticating the request.
   *
   * @param userInfoRequestConverter an {@link AuthenticationConverter} used when
   * attempting to extract an UserInfo Request from {@link ServerHttpExchange}
   * @return the {@link OidcUserInfoEndpointConfigurer} for further configuration
   */
  public OidcUserInfoEndpointConfigurer userInfoRequestConverter(AuthenticationConverter userInfoRequestConverter) {
    Assert.notNull(userInfoRequestConverter, "userInfoRequestConverter is required");
    this.userInfoRequestConverters.add(userInfoRequestConverter);
    return this;
  }

  /**
   * Sets the {@code Consumer} providing access to the {@code List} of default and
   * (optionally) added {@link #userInfoRequestConverter(AuthenticationConverter)
   * AuthenticationConverter}'s allowing the ability to add, remove, or customize a
   * specific {@link AuthenticationConverter}.
   *
   * @param userInfoRequestConvertersConsumer the {@code Consumer} providing access to
   * the {@code List} of default and (optionally) added
   * {@link AuthenticationConverter}'s
   * @return the {@link OidcUserInfoEndpointConfigurer} for further configuration
   */
  public OidcUserInfoEndpointConfigurer userInfoRequestConverters(
          Consumer<List<AuthenticationConverter>> userInfoRequestConvertersConsumer) {
    Assert.notNull(userInfoRequestConvertersConsumer, "userInfoRequestConvertersConsumer is required");
    this.userInfoRequestConvertersConsumer = userInfoRequestConvertersConsumer;
    return this;
  }

  /**
   * Adds an {@link AuthenticationProvider} used for authenticating an
   * {@link OidcUserInfoAuthenticationToken}.
   *
   * @param authenticationProvider an {@link AuthenticationProvider} used for
   * authenticating an {@link OidcUserInfoAuthenticationToken}
   * @return the {@link OidcUserInfoEndpointConfigurer} for further configuration
   */
  public OidcUserInfoEndpointConfigurer authenticationProvider(AuthenticationProvider authenticationProvider) {
    Assert.notNull(authenticationProvider, "authenticationProvider is required");
    this.authenticationProviders.add(authenticationProvider);
    return this;
  }

  /**
   * Sets the {@code Consumer} providing access to the {@code List} of default and
   * (optionally) added {@link #authenticationProvider(AuthenticationProvider)
   * AuthenticationProvider}'s allowing the ability to add, remove, or customize a
   * specific {@link AuthenticationProvider}.
   *
   * @param authenticationProvidersConsumer the {@code Consumer} providing access to the
   * {@code List} of default and (optionally) added {@link AuthenticationProvider}'s
   * @return the {@link OidcUserInfoEndpointConfigurer} for further configuration
   */
  public OidcUserInfoEndpointConfigurer authenticationProviders(
          Consumer<List<AuthenticationProvider>> authenticationProvidersConsumer) {
    Assert.notNull(authenticationProvidersConsumer, "authenticationProvidersConsumer is required");
    this.authenticationProvidersConsumer = authenticationProvidersConsumer;
    return this;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OidcUserInfoAuthenticationToken} and returning the {@link OidcUserInfo
   * UserInfo Response}.
   *
   * @param userInfoResponseHandler the {@link AuthenticationSuccessHandler} used for
   * handling an {@link OidcUserInfoAuthenticationToken}
   * @return the {@link OidcUserInfoEndpointConfigurer} for further configuration
   */
  public OidcUserInfoEndpointConfigurer userInfoResponseHandler(
          AuthenticationSuccessHandler userInfoResponseHandler) {
    this.userInfoResponseHandler = userInfoResponseHandler;
    return this;
  }

  /**
   * Sets the {@link AuthenticationFailureHandler} used for handling an
   * {@link OAuth2AuthenticationException} and returning the {@link OAuth2Error Error
   * Response}.
   *
   * @param errorResponseHandler the {@link AuthenticationFailureHandler} used for
   * handling an {@link OAuth2AuthenticationException}
   * @return the {@link OidcUserInfoEndpointConfigurer} for further configuration
   */
  public OidcUserInfoEndpointConfigurer errorResponseHandler(AuthenticationFailureHandler errorResponseHandler) {
    this.errorResponseHandler = errorResponseHandler;
    return this;
  }

  /**
   * Sets the {@link Function} used to extract claims from
   * {@link OidcUserInfoAuthenticationContext} to an instance of {@link OidcUserInfo}
   * for the UserInfo response.
   *
   * <p>
   * The {@link OidcUserInfoAuthenticationContext} gives the mapper access to the
   * {@link OidcUserInfoAuthenticationToken}, as well as, the following context
   * attributes:
   * <ul>
   * <li>{@link OidcUserInfoAuthenticationContext#getAccessToken()} containing the
   * bearer token used to make the request.</li>
   * <li>{@link OidcUserInfoAuthenticationContext#getAuthorization()} containing the
   * {@link OidcIdToken} and {@link OAuth2AccessToken} associated with the bearer token
   * used to make the request.</li>
   * </ul>
   *
   * @param userInfoMapper the {@link Function} used to extract claims from
   * {@link OidcUserInfoAuthenticationContext} to an instance of {@link OidcUserInfo}
   * @return the {@link OidcUserInfoEndpointConfigurer} for further configuration
   */
  public OidcUserInfoEndpointConfigurer userInfoMapper(
          Function<OidcUserInfoAuthenticationContext, OidcUserInfo> userInfoMapper) {
    this.userInfoMapper = userInfoMapper;
    return this;
  }

  @Override
  void init(HttpSecurity httpSecurity) {
    AuthorizationServerSettings authorizationServerSettings = OAuth2ConfigurerUtils
            .getAuthorizationServerSettings(httpSecurity);
    String userInfoEndpointUri = authorizationServerSettings.isMultipleIssuersAllowed()
            ? OAuth2ConfigurerUtils
            .withMultipleIssuersPattern(authorizationServerSettings.getOidcUserInfoEndpoint())
            : authorizationServerSettings.getOidcUserInfoEndpoint();
    this.requestMatcher = new OrRequestMatcher(
            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, userInfoEndpointUri),
            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, userInfoEndpointUri));

    List<AuthenticationProvider> authenticationProviders = createDefaultAuthenticationProviders(httpSecurity);
    if (!this.authenticationProviders.isEmpty()) {
      authenticationProviders.addAll(0, this.authenticationProviders);
    }
    this.authenticationProvidersConsumer.accept(authenticationProviders);
    authenticationProviders.forEach(
            (authenticationProvider) -> httpSecurity.authenticationProvider(postProcess(authenticationProvider)));
  }

  @Override
  void configure(HttpSecurity httpSecurity) {
    AuthenticationManager authenticationManager = httpSecurity.getSharedObject(AuthenticationManager.class);
    AuthorizationServerSettings authorizationServerSettings = OAuth2ConfigurerUtils
            .getAuthorizationServerSettings(httpSecurity);

    String userInfoEndpointUri = authorizationServerSettings.isMultipleIssuersAllowed()
            ? OAuth2ConfigurerUtils
            .withMultipleIssuersPattern(authorizationServerSettings.getOidcUserInfoEndpoint())
            : authorizationServerSettings.getOidcUserInfoEndpoint();
    OidcUserInfoEndpointFilter oidcUserInfoEndpointFilter = new OidcUserInfoEndpointFilter(authenticationManager,
            userInfoEndpointUri);
    List<AuthenticationConverter> authenticationConverters = createDefaultAuthenticationConverters();
    if (!this.userInfoRequestConverters.isEmpty()) {
      authenticationConverters.addAll(0, this.userInfoRequestConverters);
    }
    this.userInfoRequestConvertersConsumer.accept(authenticationConverters);
    oidcUserInfoEndpointFilter
            .setAuthenticationConverter(new DelegatingAuthenticationConverter(authenticationConverters));
    if (this.userInfoResponseHandler != null) {
      oidcUserInfoEndpointFilter.setAuthenticationSuccessHandler(this.userInfoResponseHandler);
    }
    if (this.errorResponseHandler != null) {
      oidcUserInfoEndpointFilter.setAuthenticationFailureHandler(this.errorResponseHandler);
    }
    httpSecurity.addFilterAfter(postProcess(oidcUserInfoEndpointFilter), AuthorizationFilter.class);
  }

  @Override
  RequestMatcher getRequestMatcher() {
    return this.requestMatcher;
  }

  private static List<AuthenticationConverter> createDefaultAuthenticationConverters() {
    List<AuthenticationConverter> authenticationConverters = new ArrayList<>();

    authenticationConverters.add((request) -> {
      Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
      return new OidcUserInfoAuthenticationToken(authentication);
    });

    return authenticationConverters;
  }

  private List<AuthenticationProvider> createDefaultAuthenticationProviders(HttpSecurity httpSecurity) {
    List<AuthenticationProvider> authenticationProviders = new ArrayList<>();

    OidcUserInfoAuthenticationProvider oidcUserInfoAuthenticationProvider = new OidcUserInfoAuthenticationProvider(
            OAuth2ConfigurerUtils.getAuthorizationService(httpSecurity));
    if (this.userInfoMapper != null) {
      oidcUserInfoAuthenticationProvider.setUserInfoMapper(this.userInfoMapper);
    }
    authenticationProviders.add(oidcUserInfoAuthenticationProvider);

    return authenticationProviders;
  }

}
