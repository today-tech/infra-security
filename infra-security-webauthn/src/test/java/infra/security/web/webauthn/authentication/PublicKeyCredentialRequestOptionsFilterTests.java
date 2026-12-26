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

package infra.security.web.webauthn.authentication;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.stubbing.Answer;
import org.skyscreamer.jsonassert.JSONAssert;

import java.nio.charset.StandardCharsets;

import infra.http.converter.HttpMessageConverter;
import infra.http.server.ServerHttpResponse;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.api.TestPublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.FilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.verifyNoInteractions;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link PublicKeyCredentialRequestOptionsFilter}.
 *
 * @author Rob Winch
 */
@ExtendWith(MockitoExtension.class)
class PublicKeyCredentialRequestOptionsFilterTests {

  @Mock
  private WebAuthnRelyingPartyOperations relyingPartyOperations;

  @Mock
  private PublicKeyCredentialRequestOptionsRepository requestOptionsRepository;

  @Mock
  private HttpMessageConverter<Object> converter;

  @Mock
  private SecurityContextHolderStrategy contextHolderStrategy;

  private PublicKeyCredentialRequestOptionsFilter filter;

  private MockRequest request;

  private MockResponse response;

  private MockMvc mockMvc;

  @BeforeEach
  void setup() {
    this.filter = new PublicKeyCredentialRequestOptionsFilter(this.relyingPartyOperations);
    this.filter.setRequestOptionsRepository(this.requestOptionsRepository);
    this.mockMvc = MockMvcBuilders.standaloneSetup().addFilter(this.filter).build();
    this.request = new MockRequest();
    this.response = new MockResponse();
  }

  @AfterEach
  void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void doFilterWhenCustomRequestMatcherThenUses() throws Exception {
    RequestMatcher requestMatcher = mock(RequestMatcher.class);
    this.filter.setRequestMatcher(requestMatcher);
    FilterChain mock = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(this.request, this.response), mock);
    verify(requestMatcher).matches(any());
  }

  @Test
  void constructorWhenNull() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> new PublicKeyCredentialRequestOptionsFilter(null));
  }

  @Test
  void doFilterWhenNoMatch() throws Exception {
    this.mockMvc.perform(post("/nomatch"))
            .andExpect(status().isNotFound())
            .andDo((result) -> assertThat(result.getResponse().getContentAsString()).isEmpty());
    verifyNoInteractions(this.relyingPartyOperations, this.requestOptionsRepository);
  }

  @Test
  void doFilterWhenNotPost() throws Exception {
    this.mockMvc.perform(get("/webauthn/authenticate/options"))
            .andExpect(status().isNotFound())
            .andDo((result) -> assertThat(result.getResponse().getContentAsString()).isEmpty());
    verifyNoInteractions(this.relyingPartyOperations, this.requestOptionsRepository);
  }

  @Test
  void doFilterWhenMatches() throws Exception {
    PublicKeyCredentialRequestOptions options = TestPublicKeyCredentialRequestOptions.create().build();
    given(this.relyingPartyOperations.createCredentialRequestOptions(any())).willReturn(options);

    PublicKeyCredentialCreationOptions mockResult = this.relyingPartyOperations
            .createPublicKeyCredentialCreationOptions(null);
    this.mockMvc.perform(post("/webauthn/authenticate/options"))
            .andExpect(status().isOk())
            .andDo((result) -> JSONAssert.assertEquals(result.getResponse().getContentAsString(), """
                    {
                    	"challenge": "cQfdGrj9zDg3zNBkOH3WPL954FTOShVy0-CoNgSewNM",
                    	"timeout": 300000,
                    	"rpId": "example.localhost",
                    	"allowCredentials": [],
                    	"userVerification": "preferred",
                    	"extensions": {}
                    }
                    """, false));
  }

  @Test
  void doFilterWhenCustom() throws Exception {
    String body = "custom body";
    willAnswer(new Answer<Void>() {
      @Override
      public Void answer(InvocationOnMock invocation) throws Throwable {
        ServerHttpResponse response = invocation.getArgument(2);
        response.getBody().write(body.getBytes(StandardCharsets.UTF_8));
        return null;
      }
    }).given(this.converter).write(any(), any(), any());
    given(this.contextHolderStrategy.getContext())
            .willReturn(new SecurityContextImpl(new TestingAuthenticationToken("user", "password", "ROLE_USER")));
    this.filter.setConverter(this.converter);
    this.filter.setSecurityContextHolderStrategy(this.contextHolderStrategy);
    PublicKeyCredentialRequestOptions options = TestPublicKeyCredentialRequestOptions.create().build();
    given(this.relyingPartyOperations.createCredentialRequestOptions(any())).willReturn(options);

    PublicKeyCredentialCreationOptions mockResult = this.relyingPartyOperations
            .createPublicKeyCredentialCreationOptions(null);
    this.mockMvc.perform(post("/webauthn/authenticate/options"))
            .andExpect(status().isOk())
            .andDo((result) -> assertThat(result.getResponse().getContentAsString()).isEqualTo(body));
  }

  @Test
  void setConverterWhenNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setConverter(null));
  }

  @Test
  void setSecurityContextHolderStrategyWhenNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setSecurityContextHolderStrategy(null));
  }

}
