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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;

import infra.http.HttpHeaders;
import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextImpl;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.webauthn.api.AuthenticatorTransport;
import infra.security.web.webauthn.api.Bytes;
import infra.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.api.PublicKeyCredentialDescriptor;
import infra.security.web.webauthn.api.TestPublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.FilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link PublicKeyCredentialCreationOptionsFilter}.
 *
 * @author Rob Winch
 */
@ExtendWith(MockitoExtension.class)
class PublicKeyCredentialCreationOptionsFilterTests {

  private static String REGISTER_OPTONS_URL = "/webauthn/register/options";

  @Mock
  private WebAuthnRelyingPartyOperations rpOperations;

  private PublicKeyCredentialCreationOptionsFilter filter;

  private MockRequest request;

  private MockResponse response;

  @BeforeEach
  void setup() {
    this.filter = new PublicKeyCredentialCreationOptionsFilter(this.rpOperations);
    this.request = new MockRequest();
    this.response = new MockResponse();
  }

  @AfterEach
  void clear() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void doFilterWhenCustomRequestMatcherThenUses() throws Exception {
    RequestMatcher requestMatcher = mock(RequestMatcher.class);
    this.filter.setRequestMatcher(requestMatcher);
    FilterChain mock = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), mock);
    verify(requestMatcher).matches(any());
  }

  @Test
  void setRequestMatcherWhenNullThenIllegalArgument() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setRequestMatcher(null));
  }

  @Test
  void constructorWhenRpOperationsIsNullThenIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new PublicKeyCredentialCreationOptionsFilter(null))
            .withMessage("rpOperations is required");
  }

  @Test
  void doFilterWhenWrongUrlThenNoInteractions() throws Exception {
    MockMvc mockMvc = mockMvc();
    mockMvc.perform(post("/foo"));
    verifyNoInteractions(this.rpOperations);
  }

  @Test
  void doFilterWhenNotAuthenticatedThenNoInvocations() throws Exception {
    MockMvc mockMvc = mockMvc();
    MockResponse response = mockMvc.perform(post(REGISTER_OPTONS_URL)).andReturn().getResponse();
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
  }

  @Test
  void doFilterWhenAnonymousThenNoInvocations() throws Exception {
    AnonymousAuthenticationToken anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
            AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    SecurityContextImpl context = new SecurityContextImpl(anonymous);
    SecurityContextHolder.setContext(context);
    MockMvc mockMvc = mockMvc();
    MockResponse response = mockMvc.perform(post(REGISTER_OPTONS_URL)).andReturn().getResponse();
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
  }

  @Test
  void doFilterWhenGetThenNoInteractions() throws Exception {
    MockMvc mockMvc = mockMvc();
    mockMvc.perform(get(REGISTER_OPTONS_URL));
    verifyNoInteractions(this.rpOperations);
  }

  @Test
  void doFilterWhenNoCredentials() throws Exception {
    PublicKeyCredentialCreationOptions options = TestPublicKeyCredentialCreationOptions
            .createPublicKeyCredentialCreationOptions()
            .build();
    given(this.rpOperations.createPublicKeyCredentialCreationOptions(any())).willReturn(options);
    MockMvc mockMvc = mockMvc();
    mockMvc.perform(matchingRequest())
            .andExpect(header().string(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE))
            .andExpect(status().isOk())
            .andExpect(content().json("""
                    		{
                    			"rp": {
                    				"name": "SimpleWebAuthn Example",
                    				"id": "example.localhost"
                    			},
                    			"user": {
                    				"name": "user@example.localhost",
                    				"id": "oWJtkJ6vJ_m5b84LB4_K7QKTCTEwLIjCh4tFMCGHO4w",
                    				"displayName": "user@example.localhost"
                    			},
                    			"challenge": "q7lCdd3SVQxdC-v8pnRAGEn1B2M-t7ZECWPwCAmhWvc",
                    			"pubKeyCredParams": [
                    				{
                    					"type": "public-key",
                    					"alg": -8
                    				},
                    				{
                    					"type": "public-key",
                    					"alg": -7
                    				},
                    				{
                    					"type": "public-key",
                    					"alg": -257
                    				}
                    			],
                    			"timeout": 300000,
                    			"excludeCredentials": [],
                    			"authenticatorSelection": {
                    				"residentKey": "required",
                    				"userVerification": "preferred"
                    			},
                    			"attestation": "none",
                    			"extensions": {
                    				"credProps": true
                    			}
                    		}
                    """));
  }

  @Test
  void doFilterWhenExcludeCredentialsThenIncludedInResponse() throws Exception {
    PublicKeyCredentialDescriptor credentialDescriptor = PublicKeyCredentialDescriptor.builder()
            .transports(AuthenticatorTransport.HYBRID)
            .id(Bytes.fromBase64("ChfoCM8CJA_wwUGDdzdtuw"))
            .build();
    PublicKeyCredentialCreationOptions options = TestPublicKeyCredentialCreationOptions
            .createPublicKeyCredentialCreationOptions()
            .excludeCredentials(Arrays.asList(credentialDescriptor))
            .build();
    given(this.rpOperations.createPublicKeyCredentialCreationOptions(any())).willReturn(options);
    MockMvc mockMvc = mockMvc();
    mockMvc.perform(matchingRequest())
            .andExpect(header().string(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE))
            .andExpect(status().isOk())
            .andExpect(content().json("""
                    		{
                    			"excludeCredentials": [
                    				{
                    					"type": "public-key",
                    					"id": "ChfoCM8CJA_wwUGDdzdtuw",
                    					"transports": [
                    						"hybrid"
                    					]
                    				}
                    			]
                    		}
                    """));
  }

  private MockHttpRequestBuilder matchingRequest() {
    TestingAuthenticationToken user = new TestingAuthenticationToken("user", "password", "ROLE_USER");
    SecurityContextHolder.setContext(new SecurityContextImpl(user));
    return post(REGISTER_OPTONS_URL);
  }

  private MockMvc mockMvc() {
    return MockMvcBuilders.standaloneSetup(new Object())
            .addFilter(new PublicKeyCredentialCreationOptionsFilter(this.rpOperations))
            .build();
  }

}
