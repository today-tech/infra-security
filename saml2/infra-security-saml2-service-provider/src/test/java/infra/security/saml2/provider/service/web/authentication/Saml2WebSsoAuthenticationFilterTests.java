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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import infra.security.saml2.provider.service.authentication.TestSaml2AuthenticationTokens;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.saml2.provider.service.web.DefaultRelyingPartyRegistrationResolver;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.security.saml2.provider.service.web.Saml2AuthenticationRequestRepository;
import infra.security.saml2.provider.service.web.Saml2AuthenticationTokenConverter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

public class Saml2WebSsoAuthenticationFilterTests {

  private Saml2WebSsoAuthenticationFilter filter;

  private RelyingPartyRegistrationRepository repository = mock(RelyingPartyRegistrationRepository.class);

  private MockRequest request = new MockRequest();

  private MockResponse response = new MockResponse();

  private AuthenticationManager authenticationManager = mock(AuthenticationManager.class);

  @BeforeEach
  public void setup() {
    this.filter = new Saml2WebSsoAuthenticationFilter(this.repository);
    this.request.setRequestURI("/login/saml2/sso/idp-registration-id");
    this.request.setParameter(Saml2ParameterNames.SAML_RESPONSE, "xml-data-goes-here");
  }

  @Test
  public void constructingFilterWithMissingRegistrationIdVariableThenThrowsException() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(
                    () -> this.filter = new Saml2WebSsoAuthenticationFilter(this.repository, "/url/missing/variable"))
            .withMessage("filterProcessesUrl must contain a {registrationId} match variable");
  }

  @Test
  public void constructingFilterWithValidRegistrationIdVariableThenSucceeds() {
    this.filter = new Saml2WebSsoAuthenticationFilter(this.repository, "/url/variable/is/present/{registrationId}");
  }

  @Test
  public void constructingFilterWithMissingRegistrationIdVariableAndCustomAuthenticationConverterThenSucceeds() {
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    this.filter = new Saml2WebSsoAuthenticationFilter(authenticationConverter, "/url/missing/variable");
  }

  @Test
  public void requiresAuthenticationWhenHappyPathThenReturnsTrue() {
    RequiresAuthenticationExposingFilter filter = new RequiresAuthenticationExposingFilter(this.repository);
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
  }

  @Test
  public void requiresAuthenticationWhenCustomProcessingUrlThenReturnsTrue() {
    RequiresAuthenticationExposingFilter filter = new RequiresAuthenticationExposingFilter(this.repository,
            "/some/other/path/{registrationId}");
    this.request.setRequestURI("/some/other/path/idp-registration-id");
    this.request.setParameter(Saml2ParameterNames.SAML_RESPONSE, "xml-data-goes-here");
    assertThat(filter.requiresAuthentication(new MockServerHttpExchange(request, response))).isTrue();
  }

  @Test
  public void attemptAuthenticationWhenRegistrationIdDoesNotExistThenThrowsException() {
    given(this.repository.findByRegistrationId("non-existent-id")).willReturn(null);
    this.filter = new Saml2WebSsoAuthenticationFilter(this.repository, "/some/other/path/{registrationId}");
    this.request.setRequestURI("/some/other/path/non-existent-id");
    this.request.setParameter(Saml2ParameterNames.SAML_RESPONSE, "response");
    assertThatExceptionOfType(Saml2AuthenticationException.class)
            .isThrownBy(() -> this.filter.attemptAuthentication(new MockServerHttpExchange(request, response)))
            .withMessage("No relying party registration found");
  }

  @Test
  public void doFilterWhenContinueChainRegistrationIdDoesNotExistThenContinues() throws Exception {
    given(this.repository.findByRegistrationId("non-existent-id")).willReturn(null);
    this.filter = new Saml2WebSsoAuthenticationFilter(this.repository, "/some/other/path/{registrationId}");
    this.filter.setContinueChainWhenNoRelyingPartyRegistrationFound(true);
    this.request.setRequestURI("/some/other/path/non-existent-id");
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain).doFilter(new MockServerHttpExchange(request, response));
  }

  @Test
  public void doFilterWhenContinueChainNoSamlResponseThenContinues() throws Exception {
    given(this.repository.findByRegistrationId("id")).willReturn(TestRelyingPartyRegistrations.full().build());
    this.filter = new Saml2WebSsoAuthenticationFilter(this.repository, "/some/other/path/{registrationId}");
    this.filter.setContinueChainWhenNoRelyingPartyRegistrationFound(true);
    this.request.setRequestURI("/some/other/path/id");
    this.request.removeParameter(Saml2ParameterNames.SAML_RESPONSE);
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain).doFilter(new MockServerHttpExchange(request, response));
  }

  @Test
  public void attemptAuthenticationWhenSavedAuthnRequestThenRemovesAuthnRequest() {
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository = mock(
            Saml2AuthenticationRequestRepository.class);
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    given(authenticationConverter.convert(new MockServerHttpExchange(request, response))).willReturn(TestSaml2AuthenticationTokens.token());
    this.filter = new Saml2WebSsoAuthenticationFilter(authenticationConverter, "/some/other/path/{registrationId}");
    this.filter.setAuthenticationManager((authentication) -> null);
    this.request.setRequestURI("/some/other/path/idp-registration-id");
    this.filter.setAuthenticationRequestRepository(authenticationRequestRepository);
    this.filter.attemptAuthentication(new MockServerHttpExchange(request, response));
    verify(authenticationRequestRepository).removeAuthenticationRequest(new MockServerHttpExchange(request, response));
  }

  @Test
  public void attemptAuthenticationAddsDetails() {
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    final Saml2AuthenticationToken token = TestSaml2AuthenticationTokens.token();
    given(authenticationConverter.convert(new MockServerHttpExchange(request, response))).willReturn(token);
    final AuthenticationDetailsSource authenticationDetailsSource = mock(AuthenticationDetailsSource.class);
    final WebAuthenticationDetails details = mock(WebAuthenticationDetails.class);
    given(authenticationDetailsSource.buildDetails(this.request)).willReturn(details);
    this.filter = new Saml2WebSsoAuthenticationFilter(authenticationConverter, "/some/other/path/{registrationId}");
    this.filter.setAuthenticationManager((authentication) -> null);
    this.filter.setAuthenticationDetailsSource(authenticationDetailsSource);
    this.filter.attemptAuthentication(new MockServerHttpExchange(request, response));
    assertThat(token.getDetails()).isEqualTo(details);
  }

  @Test
  public void attemptAuthenticationWhenAuthenticationNotAbstractAuthenticationTokenDoesNotAddDetails() {
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    final Authentication authenticationWithoutDetails = mock(Authentication.class);
    given(authenticationConverter.convert(new MockServerHttpExchange(request, response))).willReturn(authenticationWithoutDetails);
    final AuthenticationDetailsSource authenticationDetailsSource = mock(AuthenticationDetailsSource.class);
    this.filter = new Saml2WebSsoAuthenticationFilter(authenticationConverter, "/some/other/path/{registrationId}");
    this.filter.setAuthenticationManager((authentication) -> null);
    this.filter.setAuthenticationDetailsSource(authenticationDetailsSource);
    assertThatNoException().isThrownBy(() -> this.filter.attemptAuthentication(new MockServerHttpExchange(request, response)));
    verifyNoInteractions(authenticationDetailsSource);
  }

  @Test
  public void setAuthenticationRequestRepositoryWhenNullThenThrowsIllegalArgument() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationRequestRepository(null))
            .withMessage("authenticationRequestRepository is required");
  }

  @Test
  public void setAuthenticationRequestRepositoryWhenExpectedAuthenticationConverterTypeThenSetLoaderIntoConverter() {
    Saml2AuthenticationTokenConverter authenticationConverter = mock(Saml2AuthenticationTokenConverter.class);
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository = mock(
            Saml2AuthenticationRequestRepository.class);
    this.filter = new Saml2WebSsoAuthenticationFilter(authenticationConverter, "/some/other/path/{registrationId}");
    this.filter.setAuthenticationRequestRepository(authenticationRequestRepository);
    verify(authenticationConverter).setAuthenticationRequestRepository(authenticationRequestRepository);
  }

  @Test
  public void setAuthenticationRequestRepositoryWhenNotExpectedAuthenticationConverterTypeThenDoNotSet() {
    AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository = mock(
            Saml2AuthenticationRequestRepository.class);
    this.filter = new Saml2WebSsoAuthenticationFilter(authenticationConverter, "/some/other/path/{registrationId}");
    this.filter.setAuthenticationRequestRepository(authenticationRequestRepository);
    verifyNoInteractions(authenticationConverter);
  }

  @Test
  public void doFilterWhenPathStartsWithRegistrationIdThenAuthenticates() throws Exception {
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full().build();
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    given(this.repository.findByRegistrationId("registration-id")).willReturn(registration);
    given(this.authenticationManager.authenticate(authentication)).willReturn(authentication);
    String loginProcessingUrl = "/{registrationId}/login/saml2/sso";
    RequestMatcher matcher = pathPattern(loginProcessingUrl);
    DefaultRelyingPartyRegistrationResolver delegate = new DefaultRelyingPartyRegistrationResolver(this.repository);
    RelyingPartyRegistrationResolver resolver = (request, id) -> {
      String registrationId = matcher.matcher(request).getVariables().get("registrationId");
      return delegate.resolve(request, registrationId);
    };
    Saml2AuthenticationTokenConverter authenticationConverter = new Saml2AuthenticationTokenConverter(resolver);
    this.filter = new Saml2WebSsoAuthenticationFilter(authenticationConverter, loginProcessingUrl);
    this.filter.setAuthenticationManager(this.authenticationManager);
    this.request.setRequestURI("/registration-id/login/saml2/sso");
    this.request.setParameter(Saml2ParameterNames.SAML_RESPONSE, "response");
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    verify(this.repository).findByRegistrationId("registration-id");
  }

  static final class RequiresAuthenticationExposingFilter extends Saml2WebSsoAuthenticationFilter {

    RequiresAuthenticationExposingFilter(RelyingPartyRegistrationRepository relyingPartyRegistrationRepository) {
      super(relyingPartyRegistrationRepository);
    }

    RequiresAuthenticationExposingFilter(RelyingPartyRegistrationRepository registrations, String url) {
      super(registrations, url);
    }

    @Override
    protected boolean requiresAuthentication(ServerHttpExchange request) {
      return super.requiresAuthentication(request);
    }

  }

}
