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

package infra.security.saml2.provider.service.web.authentication;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.saml2.core.Saml2Error;
import infra.security.saml2.core.Saml2ErrorCodes;
import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.web.DefaultRelyingPartyRegistrationResolver;
import infra.security.saml2.provider.service.web.HttpSessionSaml2AuthenticationRequestRepository;
import infra.security.saml2.provider.service.web.Saml2AuthenticationRequestRepository;
import infra.security.saml2.provider.service.web.Saml2AuthenticationTokenConverter;
import infra.security.web.authentication.AbstractAuthenticationProcessingFilter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import infra.security.web.util.matcher.OrRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;

public class Saml2WebSsoAuthenticationFilter extends AbstractAuthenticationProcessingFilter {

  public static final String DEFAULT_FILTER_PROCESSES_URI = "/login/saml2/sso/{registrationId}";

  private static final RequestMatcher DEFAULT_REQUEST_MATCHER = new OrRequestMatcher(
          pathPattern(DEFAULT_FILTER_PROCESSES_URI), pathPattern("/login/saml2/sso"));

  private final AuthenticationConverter authenticationConverter;

  private Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository = new HttpSessionSaml2AuthenticationRequestRepository();

  private boolean continueChainWhenNoRelyingPartyRegistrationFound = false;

  /**
   * Creates a {@code Saml2WebSsoAuthenticationFilter} authentication filter that is
   * configured to use the {@link #DEFAULT_FILTER_PROCESSES_URI} processing URL
   *
   * @param relyingPartyRegistrationRepository - repository of configured SAML 2
   * entities. Required.
   */
  public Saml2WebSsoAuthenticationFilter(RelyingPartyRegistrationRepository relyingPartyRegistrationRepository) {
    this(relyingPartyRegistrationRepository, DEFAULT_FILTER_PROCESSES_URI);
    RequestMatcher processUri = pathPattern(DEFAULT_FILTER_PROCESSES_URI);
    setRequiresAuthenticationRequestMatcher(processUri);
  }

  /**
   * Creates a {@code Saml2WebSsoAuthenticationFilter} authentication filter
   *
   * @param relyingPartyRegistrationRepository - repository of configured SAML 2
   * entities. Required.
   * @param filterProcessesUrl the processing URL, must contain a {registrationId}
   * variable. Required.
   */
  public Saml2WebSsoAuthenticationFilter(RelyingPartyRegistrationRepository relyingPartyRegistrationRepository,
          String filterProcessesUrl) {
    this(new Saml2AuthenticationTokenConverter(
            new DefaultRelyingPartyRegistrationResolver(relyingPartyRegistrationRepository)), filterProcessesUrl);
    Assert.isTrue(filterProcessesUrl.contains("{registrationId}"),
            "filterProcessesUrl must contain a {registrationId} match variable");
  }

  /**
   * Creates a {@link Saml2WebSsoAuthenticationFilter} that is configured to use the
   * {@link #DEFAULT_FILTER_PROCESSES_URI} processing URL
   *
   * @param authenticationConverter the strategy for converting an
   * {@link ServerHttpExchange} into an {@link Authentication}
   */
  public Saml2WebSsoAuthenticationFilter(AuthenticationConverter authenticationConverter) {
    super(DEFAULT_REQUEST_MATCHER);
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
    setAllowSessionCreation(true);
    setSessionAuthenticationStrategy(new ChangeSessionIdAuthenticationStrategy());
    setAuthenticationConverter(authenticationConverter);
  }

  /**
   * Creates a {@link Saml2WebSsoAuthenticationFilter} given the provided parameters
   *
   * @param authenticationConverter the strategy for converting an
   * {@link ServerHttpExchange} into an {@link Authentication}
   * @param filterProcessesUrl the processing URL
   */
  public Saml2WebSsoAuthenticationFilter(AuthenticationConverter authenticationConverter, String filterProcessesUrl) {
    super(filterProcessesUrl);
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    Assert.hasText(filterProcessesUrl, "filterProcessesUrl must contain a URL pattern");
    this.authenticationConverter = authenticationConverter;
    setAllowSessionCreation(true);
    setSessionAuthenticationStrategy(new ChangeSessionIdAuthenticationStrategy());
    setAuthenticationConverter(authenticationConverter);
  }

  @Override
  protected boolean requiresAuthentication(ServerHttpExchange request) {
    return super.requiresAuthentication(request);
  }

  @Override
  public @Nullable Authentication attemptAuthentication(ServerHttpExchange request)
          throws AuthenticationException {
    Authentication authentication = this.authenticationConverter.convert(request);
    if (authentication == null) {
      if (this.continueChainWhenNoRelyingPartyRegistrationFound) {
        return null;
      }
      Saml2Error saml2Error = new Saml2Error(Saml2ErrorCodes.RELYING_PARTY_REGISTRATION_NOT_FOUND,
              "No relying party registration found");
      throw new Saml2AuthenticationException(saml2Error);
    }
    setDetails(request, authentication);
    this.authenticationRequestRepository.removeAuthenticationRequest(request);
    return getAuthenticationManager().authenticate(authentication);
  }

  /**
   * Use the given {@link Saml2AuthenticationRequestRepository} to remove the saved
   * authentication request. If the {@link #authenticationConverter} is of the type
   * {@link Saml2AuthenticationTokenConverter}, the
   * {@link Saml2AuthenticationRequestRepository} will also be set into the
   * {@link #authenticationConverter}.
   *
   * @param authenticationRequestRepository the
   * {@link Saml2AuthenticationRequestRepository} to use
   */
  public void setAuthenticationRequestRepository(
          Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository) {
    Assert.notNull(authenticationRequestRepository, "authenticationRequestRepository is required");
    this.authenticationRequestRepository = authenticationRequestRepository;
    setAuthenticationRequestRepositoryIntoAuthenticationConverter(authenticationRequestRepository);
  }

  private void setAuthenticationRequestRepositoryIntoAuthenticationConverter(
          Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository) {
    if (this.authenticationConverter instanceof Saml2AuthenticationTokenConverter authenticationTokenConverter) {
      authenticationTokenConverter.setAuthenticationRequestRepository(authenticationRequestRepository);
    }
  }

  private void setDetails(ServerHttpExchange request, Authentication authentication) {
    if (authentication.getDetails() != null) {
      return;
    }
    if (authentication instanceof AbstractAuthenticationToken token) {
      Object details = this.authenticationDetailsSource.buildDetails(request);
      token.setDetails(details);
    }
  }

  /**
   * Indicate whether to continue with the rest of the filter chain in the event that no
   * relying party registration is found. This is {@code false} by default, meaning that
   * it will throw an exception.
   *
   * @param continueChain whether to continue
   */
  public void setContinueChainWhenNoRelyingPartyRegistrationFound(boolean continueChain) {
    this.continueChainWhenNoRelyingPartyRegistrationFound = continueChain;
  }

}
