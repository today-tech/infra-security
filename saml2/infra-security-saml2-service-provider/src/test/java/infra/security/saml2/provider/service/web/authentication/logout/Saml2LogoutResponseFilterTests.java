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

package infra.security.saml2.provider.service.web.authentication.logout;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.saml2.core.Saml2Error;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutResponseValidator;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutValidatorResult;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.Saml2MessageBinding;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.security.web.authentication.logout.LogoutSuccessHandler;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static infra.security.web.servlet.TestMockHttpServletRequests.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.mock;
import static org.mockito.BDDMockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link Saml2LogoutResponseFilter}
 */
public class Saml2LogoutResponseFilterTests {

  RelyingPartyRegistrationResolver relyingPartyRegistrationResolver = mock(RelyingPartyRegistrationResolver.class);

  Saml2LogoutRequestRepository logoutRequestRepository = mock(Saml2LogoutRequestRepository.class);

  Saml2LogoutResponseValidator logoutResponseValidator = mock(Saml2LogoutResponseValidator.class);

  LogoutSuccessHandler logoutSuccessHandler = mock(LogoutSuccessHandler.class);

  Saml2LogoutResponseFilter logoutResponseProcessingFilter = new Saml2LogoutResponseFilter(
          this.relyingPartyRegistrationResolver, this.logoutResponseValidator, this.logoutSuccessHandler);

  @BeforeEach
  public void setUp() {
    this.logoutResponseProcessingFilter.setLogoutRequestRepository(this.logoutRequestRepository);
  }

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void doFilterWhenSamlResponsePostThenLogout() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_RESPONSE, "response")
            .build();
    MockResponse response = new MockResponse();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.relyingPartyRegistrationResolver.resolve(context, "registration-id")).willReturn(registration);
    Saml2LogoutRequest logoutRequest = Saml2LogoutRequest.withRelyingPartyRegistration(registration)
            .samlRequest("request")
            .build();
    given(this.logoutRequestRepository.removeLogoutRequest(context)).willReturn(logoutRequest);
    given(this.logoutResponseValidator.validate(any())).willReturn(Saml2LogoutValidatorResult.success());
    this.logoutResponseProcessingFilter.doFilter(context, new MockFilterChain());
    verify(this.logoutResponseValidator).validate(any());
    verify(this.logoutSuccessHandler).onLogoutSuccess(any(), any());
  }

  @Test
  public void doFilterWhenSamlResponseRedirectThenLogout() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = get("/logout/saml2/slo").build();
    request.setParameter(Saml2ParameterNames.SAML_RESPONSE, "response");
    MockResponse response = new MockResponse();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
            .singleLogoutServiceBinding(Saml2MessageBinding.REDIRECT)
            .build();
    given(this.relyingPartyRegistrationResolver.resolve(new MockServerHttpExchange(request, response), "registration-id")).willReturn(registration);
    Saml2LogoutRequest logoutRequest = Saml2LogoutRequest.withRelyingPartyRegistration(registration)
            .samlRequest("request")
            .build();
    given(this.logoutRequestRepository.removeLogoutRequest(new MockServerHttpExchange(request,response))).willReturn(logoutRequest);
    given(this.logoutResponseValidator.validate(any())).willReturn(Saml2LogoutValidatorResult.success());
    this.logoutResponseProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verify(this.logoutResponseValidator).validate(any());
    verify(this.logoutSuccessHandler).onLogoutSuccess(any(), any());
  }

  @Test
  public void doFilterWhenRequestMismatchesThenNoLogout() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout").param(Saml2ParameterNames.SAML_REQUEST, "request").build();
    MockResponse response = new MockResponse();
    this.logoutResponseProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verifyNoInteractions(this.logoutResponseValidator, this.logoutSuccessHandler);
  }

  @Test
  public void doFilterWhenNoSamlRequestOrResponseThenNoLogout() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").build();
    MockResponse response = new MockResponse();
    this.logoutResponseProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verifyNoInteractions(this.logoutResponseValidator, this.logoutSuccessHandler);
  }

  @Test
  public void doFilterWhenValidatorFailsThenStops() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_RESPONSE, "response")
            .build();
    MockResponse response = new MockResponse();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full().build();
    given(this.relyingPartyRegistrationResolver.resolve(new MockServerHttpExchange(request,response), "registration-id")).willReturn(registration);
    Saml2LogoutRequest logoutRequest = Saml2LogoutRequest.withRelyingPartyRegistration(registration)
            .samlRequest("request")
            .build();
    given(this.logoutRequestRepository.removeLogoutRequest(new MockServerHttpExchange(request,response))).willReturn(logoutRequest);
    given(this.logoutResponseValidator.validate(any()))
            .willReturn(Saml2LogoutValidatorResult.withErrors(new Saml2Error("error", "description")).build());
    this.logoutResponseProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    verify(this.logoutResponseValidator).validate(any());
    verifyNoInteractions(this.logoutSuccessHandler);
  }

  @Test
  public void doFilterWhenNoRelyingPartyLogoutThen401() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    SecurityContextHolder.getContext().setAuthentication(authentication);
    MockRequest request = post("/logout/saml2/slo").param(Saml2ParameterNames.SAML_RESPONSE, "response")
            .build();
    MockResponse response = new MockResponse();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
            .singleLogoutServiceLocation(null)
            .singleLogoutServiceResponseLocation(null)
            .build();
    given(this.relyingPartyRegistrationResolver.resolve(any(), any())).willReturn(registration);
    Saml2LogoutRequest logoutRequest = Saml2LogoutRequest.withRelyingPartyRegistration(registration)
            .samlRequest("request")
            .build();
    given(this.logoutRequestRepository.removeLogoutRequest(new MockServerHttpExchange(request,response))).willReturn(logoutRequest);
    this.logoutResponseProcessingFilter.doFilter(new MockServerHttpExchange(request,response), new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(401);
    verifyNoInteractions(this.logoutSuccessHandler);
  }

}
