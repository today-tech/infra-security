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

package infra.security.web.webauthn.registration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.skyscreamer.jsonassert.JSONAssert;

import infra.http.HttpStatus;
import infra.http.converter.GenericHttpMessageConverter;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.SingleResultAuthorizationManager;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.webauthn.api.Bytes;
import infra.security.web.webauthn.api.ImmutableCredentialRecord;
import infra.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.api.TestCredentialRecords;
import infra.security.web.webauthn.api.TestPublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.management.UserCredentialRepository;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import infra.test.web.mock.request.MockMvcRequestBuilders;
import infra.web.FilterChain;
import infra.web.mock.DefaultMockContext;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link WebAuthnRegistrationFilter}.
 *
 * @author Rob Winch
 */
@ExtendWith(MockitoExtension.class)
class WebAuthnRegistrationFilterTests {

  @Mock
  private UserCredentialRepository userCredentials;

  @Mock
  private WebAuthnRelyingPartyOperations operations;

  @Mock
  private GenericHttpMessageConverter<Object> converter;

  @Mock
  private PublicKeyCredentialCreationOptionsRepository creationOptionsRepository;

  @Mock
  private FilterChain chain;

  private MockRequest request = new MockRequest();

  private MockResponse response = new MockResponse();

  private static final String REGISTRATION_REQUEST_BODY = """
          {
          	"publicKey": {
          		"credential": {
          			"id": "dYF7EGnRFFIXkpXi9XU2wg",
          			"rawId": "dYF7EGnRFFIXkpXi9XU2wg",
          			"response": {
          				"attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViUy9GqwTRaMpzVDbXq1dyEAXVOxrou08k22ggRC45MKNhdAAAAALraVWanqkAfvZZFYZpVEg0AEHWBexBp0RRSF5KV4vV1NsKlAQIDJiABIVggQjmrekPGzyqtoKK9HPUH-8Z2FLpoqkklFpFPQVICQ3IiWCD6I9Jvmor685fOZOyGXqUd87tXfvJk8rxj9OhuZvUALA",
          				"clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiSl9RTi10SFJYRWVKYjlNcUNrWmFPLUdOVmlibXpGVGVWMk43Z0ptQUdrQSIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5sb2NhbGhvc3Q6ODQ0MyIsImNyb3NzT3JpZ2luIjpmYWxzZX0",
          				"transports": [
          					"internal",
          					"hybrid"
          				]
          			},
          			"type": "public-key",
          			"clientExtensionResults": {},
          			"authenticatorAttachment": "platform"
          		},
          		"label": "1password"
          	}
          }
          """;

  private WebAuthnRegistrationFilter filter;

  @BeforeEach
  void setup() {
    this.filter = new WebAuthnRegistrationFilter(this.userCredentials, this.operations);
  }

  @Test
  void doFilterWhenCustomRequestRegisterCredentialMatcherThenUses() throws Exception {
    RequestMatcher requestMatcher = mock(RequestMatcher.class);
    this.filter.setRegisterCredentialMatcher(requestMatcher);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    verify(requestMatcher).matches(any());
  }

  @Test
  void doFilterWhenCustomRequestRemoveCredentialMatcherThenUses() throws Exception {
    RequestMatcher requestMatcher = mock(RequestMatcher.class);
    given(requestMatcher.matcher(any())).willReturn(RequestMatcher.MatchResult.notMatch());
    this.filter.setRemoveCredentialMatcher(requestMatcher);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    verify(requestMatcher).matcher(any());
  }

  @Test
  void setRequestRegisterCredentialWhenNullThenIllegalArgument() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setRegisterCredentialMatcher(null));
  }

  @Test
  void setRequestRemoveCredentialWhenNullThenIllegalArgument() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setRemoveCredentialMatcher(null));
  }

  @Test
  void constructorWhenNullUserCredentials() {
    assertThatIllegalArgumentException().isThrownBy(() -> new WebAuthnRegistrationFilter(null, this.operations));
  }

  @Test
  void constructorWhenNullOperations() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new WebAuthnRegistrationFilter(this.userCredentials, null));
  }

  @Test
  void doFilterWhenRegisterUrlDoesNotMatchThenChainContinues() throws Exception {
    MockResponse response = mock(MockResponse.class);
    this.filter.setConverter(this.converter);
    this.filter.setCreationOptionsRepository(this.creationOptionsRepository);
    this.filter.doFilter(new MockServerHttpExchange(post("/nomatch").buildRequest(new DefaultMockContext()), response), this.chain);
    verifyNoInteractions(this.converter, this.creationOptionsRepository, response);
    verify(this.chain).doFilter(any());
  }

  @Test
  void doFilterWhenRegisterMethodDoesNotMatchThenChainContinues() throws Exception {
    MockResponse response = mock(MockResponse.class);
    this.filter.setConverter(this.converter);
    this.filter.setCreationOptionsRepository(this.creationOptionsRepository);
    this.filter.doFilter(
            new MockServerHttpExchange(get(WebAuthnRegistrationFilter.DEFAULT_REGISTER_CREDENTIAL_URL).buildRequest(new DefaultMockContext()), response), this.chain);
    verifyNoInteractions(this.converter, this.creationOptionsRepository, response);
    verify(this.chain).doFilter(any());
  }

  @Test
  void doFilterWhenRegisterNoBodyThenBadRequest() throws Exception {
    this.filter.doFilter(new MockServerHttpExchange(registerCredentialRequest(""), this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
  }

  @Test
  void doFilterWhenInvalidJsonThenBadRequest() throws Exception {
    this.filter.doFilter(new MockServerHttpExchange(registerCredentialRequest("{"), this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
  }

  @Test
  void doFilterWhenRegisterOptionsNullThenBadRequest() throws Exception {
    this.filter.setCreationOptionsRepository(this.creationOptionsRepository);
    MockRequest request = registerCredentialRequest(REGISTRATION_REQUEST_BODY);
    this.filter.doFilter(new MockServerHttpExchange(request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
  }

  @Test
  void doFilterWhenRegisterSuccessThenOk() throws Exception {
    this.filter.setCreationOptionsRepository(this.creationOptionsRepository);
    PublicKeyCredentialCreationOptions creationOptions = TestPublicKeyCredentialCreationOptions
            .createPublicKeyCredentialCreationOptions()
            .build();
    given(this.creationOptionsRepository.load(any())).willReturn(creationOptions);
    ImmutableCredentialRecord userCredential = TestCredentialRecords.userCredential().build();
    given(this.operations.registerCredential(any())).willReturn(userCredential);
    MockRequest request = registerCredentialRequest(REGISTRATION_REQUEST_BODY);
    this.filter.doFilter(new MockServerHttpExchange(request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.OK.value());
    String actualBody = this.response.getContentAsString();
    String expectedBody = """
            {
            	"success": true
            }
            """;
    JSONAssert.assertEquals(expectedBody, actualBody, false);
    verify(this.creationOptionsRepository).save(any(), any());
  }

  @Test
  void doFilterWhenDeleteSuccessThenNoContent() throws Exception {
    this.filter.setDeleteCredentialAuthorizationManager(SingleResultAuthorizationManager.permitAll());
    MockRequest request = MockMvcRequestBuilders.delete("/webauthn/register/123456")
            .buildRequest(new DefaultMockContext());
    this.filter.doFilter(new MockServerHttpExchange(request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.NO_CONTENT.value());
  }

  @Test
  void setDeleteCredentialAuthorizationManagerWhenNullThenIllegalArgument() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.filter.setDeleteCredentialAuthorizationManager(null));
  }

  @Test
  void doFilterWhenDeleteAndCustomAuthorizationManagerThenUses() throws Exception {
    AuthorizationManager<Bytes> authorizationManager = mock(AuthorizationManager.class);
    given(authorizationManager.authorize(any(), any())).willReturn(new AuthorizationDecision(true));
    this.filter.setDeleteCredentialAuthorizationManager(authorizationManager);
    MockRequest request = MockMvcRequestBuilders.delete("/webauthn/register/123456")
            .buildRequest(new DefaultMockContext());
    this.filter.doFilter(new MockServerHttpExchange(request, this.response), this.chain);
    verify(authorizationManager).authorize(any(), any());
  }

  @Test
  void doFilterWhenDeleteAndAuthorizationDeniedThenForbidden() throws Exception {
    AuthorizationManager<Bytes> authorizationManager = mock(AuthorizationManager.class);
    given(authorizationManager.authorize(any(), any())).willReturn(new AuthorizationDecision(false));
    this.filter.setDeleteCredentialAuthorizationManager(authorizationManager);
    MockRequest request = MockMvcRequestBuilders.delete("/webauthn/register/123456")
            .buildRequest(new DefaultMockContext());
    this.filter.doFilter(new MockServerHttpExchange(request, this.response), this.chain);
    assertThat(this.response.getStatus()).isEqualTo(HttpStatus.FORBIDDEN.value());
  }

  private static MockRequest registerCredentialRequest(String body) {
    return MockMvcRequestBuilders.post(WebAuthnRegistrationFilter.DEFAULT_REGISTER_CREDENTIAL_URL)
            .content(body)
            .buildRequest(new DefaultMockContext());
  }

}
