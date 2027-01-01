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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.webauthn.registration;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.security.web.webauthn.api.ImmutableCredentialRecord;
import infra.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import infra.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import infra.security.web.webauthn.api.TestBytes;
import infra.security.web.webauthn.api.TestCredentialRecords;
import infra.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import infra.security.web.webauthn.management.UserCredentialRepository;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.RequestBuilder;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.filter.ForwardedHeaderFilter;
import infra.web.mock.MockResponse;
import infra.web.util.HtmlUtils;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class DefaultWebAuthnRegistrationPageGeneratingFilterTests {

  @Mock
  private PublicKeyCredentialUserEntityRepository userEntities;

  @Mock
  private UserCredentialRepository userCredentials;

  @BeforeEach
  void authenticate() {
    SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"));
  }

  @AfterEach
  void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void unauthenticatedRequestsDoNotLookUpCredentials() throws Exception {
    SecurityContextHolder.clearContext();
    assertThat(bodyAsString(matchingRequest())).contains("No Passkeys");
    verifyNoInteractions(this.userEntities, this.userCredentials);
  }

  @Test
  void constructorWhenNullUserEntities() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DefaultWebAuthnRegistrationPageGeneratingFilter(null, this.userCredentials))
            .withMessage("userEntities is required");
  }

  @Test
  void constructorWhenNullUserCredentials() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DefaultWebAuthnRegistrationPageGeneratingFilter(this.userEntities, null))
            .withMessage("userCredentials is required");
  }

  @Test
  void doFilterWhenNotMatchThenNoInteractions() throws Exception {
    MockMvc mockMvc = mockMvc();
    mockMvc.perform(get("/not-match"));

    verifyNoInteractions(this.userEntities, this.userCredentials);
  }

  @Test
  void doFilterThenCsrfDataAttrsPresent() throws Exception {
    PublicKeyCredentialUserEntity userEntity = ImmutablePublicKeyCredentialUserEntity.builder()
            .name("user")
            .id(TestBytes.get())
            .displayName("User")
            .build();
    given(this.userEntities.findByUsername("user")).willReturn(userEntity);
    given(this.userCredentials.findByUserId(userEntity.getId()))
            .willReturn(List.of(TestCredentialRecords.userCredential().build()));
    String body = bodyAsString(matchingRequest());
    assertThat(body).contains("setupRegistration({\"X-CSRF-TOKEN\" : \"CSRF_TOKEN\"}");
    assertThat(body.replaceAll("\\s", "")).contains("""
            <form class="delete-form no-margin" method="post" action="/webauthn/register/NauGCN7bZ5jEBwThcde51g">
            	<input type="hidden" name="method" value="delete">
            	<input type="hidden" name="_csrf" value="CSRF_TOKEN">
            	<button class="primary small" type="submit">Delete</button>
            </form>""".replaceAll("\\s", ""));
  }

  @Test
  void doFilterWhenNullPublicKeyCredentialUserEntityThenNoResults() throws Exception {
    String body = bodyAsString(matchingRequest());
    assertThat(body).contains("No Passkeys");
    verifyNoInteractions(this.userCredentials);
  }

  @Test
  void doFilterWhenNoCredentialsThenNoResults() throws Exception {
    PublicKeyCredentialUserEntity userEntity = ImmutablePublicKeyCredentialUserEntity.builder()
            .name("user")
            .id(TestBytes.get())
            .displayName("User")
            .build();
    given(this.userEntities.findByUsername("user")).willReturn(userEntity);
    given(this.userCredentials.findByUserId(userEntity.getId())).willReturn(Collections.emptyList());
    String body = bodyAsString(matchingRequest());
    assertThat(body).contains("No Passkeys");
    verify(this.userCredentials).findByUserId(any());
  }

  @Test
  void doFilterWhenResultsThenDisplayed() throws Exception {
    PublicKeyCredentialUserEntity userEntity = ImmutablePublicKeyCredentialUserEntity.builder()
            .name("user")
            .id(TestBytes.get())
            .displayName("User")
            .build();

    ImmutableCredentialRecord credential = TestCredentialRecords.userCredential()
            .created(LocalDateTime.of(2024, 9, 17, 10, 10, 42, 999_999_999).toInstant(ZoneOffset.UTC))
            .lastUsed(LocalDateTime.of(2024, 9, 18, 11, 11, 42, 999_999_999).toInstant(ZoneOffset.UTC))
            .build();
    given(this.userEntities.findByUsername("user")).willReturn(userEntity);
    given(this.userCredentials.findByUserId(userEntity.getId())).willReturn(Arrays.asList(credential));
    String body = bodyAsString(matchingRequest());
    assertThat(body).isEqualTo(
            """
                    <html>
                    	<head>
                    		<meta charset="utf-8">
                    		<meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
                    		<meta name="description" content="">
                    		<meta name="author" content="">
                    		<title>WebAuthn Registration</title>
                    		<link href="/default-ui.css" rel="stylesheet" />
                    		<script type="text/javascript" src="/login/webauthn.js"></script>
                    		<script type="text/javascript">
                    		<!--
                    			const ui = {
                    				getRegisterButton: function() {
                    					return document.getElementById('register')
                    				},
                    				getSuccess: function() {
                    					return document.getElementById('success')
                    				},
                    				getError: function() {
                    					return document.getElementById('error')
                    				},
                    				getLabelInput: function() {
                    					return document.getElementById('label')
                    				},
                    				getDeleteForms: function() {
                    					return Array.from(document.getElementsByClassName("delete-form"))
                    				},
                    			}
                    			document.addEventListener("DOMContentLoaded",() => setupRegistration({"X-CSRF-TOKEN" : "CSRF_TOKEN"}, "", ui));
                    		//-->
                    		</script>
                    	</head>
                    	<body>
                    		<div class="content">
                    			<h2 class="center">WebAuthn Registration</h2>
                    			<form class="default-form" method="post" action="#" onclick="return false">
                    				<div id="success" class="alert alert-success" role="alert">Success!</div>
                    				<div id="error" class="alert alert-danger" role="alert"></div>
                    				<p>
                    					<label for="label" class="screenreader">Passkey Label</label>
                    					<input type="text" id="label" name="label" placeholder="Passkey Label" required autofocus>
                    				</p>
                    				<button id="register" class="primary" type="submit">Register</button>
                    			</form>
                    			<table class="table table-striped">
                    				<thead>
                    					<tr class="table-header">
                    						<th>Label</th>
                    						<th>Created</th>
                    						<th>Last Used</th>
                    						<th>Signature Count</th>
                    						<th>Delete</th>
                    					</tr>
                    				</thead>
                    				<tbody>
                    					<tr class="v-middle">
                    						<td>label</td>
                    						<td>2024-09-17T10:10:42Z</td>
                    						<td>2024-09-18T11:11:42Z</td>
                    						<td class="center">0</td>
                    						<td>
                    							<form class="delete-form no-margin" method="post" action="/webauthn/register/NauGCN7bZ5jEBwThcde51g">
                    								<input type="hidden" name="method" value="delete">
                    								<input type="hidden" name="_csrf" value="CSRF_TOKEN">
                    								<button class="primary small" type="submit">Delete</button>
                    							</form>
                    						</td>
                    					</tr>
                    				</tbody>
                    			</table>
                    		</div>
                    	</body>
                    </html>
                    """);
  }

  @Test
  void doFilterWhenResultsContainEntitiesThenEncoded() throws Exception {
    String label = "<script>alert('Hello');</script>";
    String htmlEncodedLabel = HtmlUtils.htmlEscape(label);
    assertThat(label).isNotEqualTo(htmlEncodedLabel);
    PublicKeyCredentialUserEntity userEntity = ImmutablePublicKeyCredentialUserEntity.builder()
            .name("user")
            .id(TestBytes.get())
            .displayName("User")
            .build();
    ImmutableCredentialRecord credential = TestCredentialRecords.userCredential().label(label).build();
    given(this.userEntities.findByUsername("user")).willReturn(userEntity);
    given(this.userCredentials.findByUserId(userEntity.getId())).willReturn(Arrays.asList(credential));
    String body = bodyAsString(matchingRequest());
    assertThat(body).doesNotContain(credential.getLabel());
    assertThat(body).contains(htmlEncodedLabel);
  }

  @Test
  void doFilterWithAndWithoutForwardedPrefix() throws Exception {
    PublicKeyCredentialUserEntity userEntity = ImmutablePublicKeyCredentialUserEntity.builder()
            .name("user")
            .id(TestBytes.get())
            .displayName("User")
            .build();
    ImmutableCredentialRecord credential = TestCredentialRecords.userCredential().build();
    given(this.userEntities.findByUsername("user")).willReturn(userEntity);
    given(this.userCredentials.findByUserId(userEntity.getId())).willReturn(Arrays.asList(credential));
    String body = bodyAsString(matchingRequest());
    assertThat(body).contains("<script type=\"text/javascript\" src=\"/login/webauthn.js\"></script>");
    assertThat(body).contains(
            "document.addEventListener(\"DOMContentLoaded\",() => setupRegistration({\"X-CSRF-TOKEN\" : \"CSRF_TOKEN\"}, \"\",");
    String prefixed = bodyAsString(matchingRequest().header("X-Forwarded-Prefix", "/app"));
    assertThat(prefixed).contains("src=\"/app/login/webauthn.js\"", "href=\"/app/default-ui.css\"",
            "setupRegistration({\"X-CSRF-TOKEN\" : \"CSRF_TOKEN\"}, \"/app\",",
            "action=\"/app/webauthn/register/" + credential.getCredentialId().toBase64UrlString() + "\"");
  }

  private String bodyAsString(RequestBuilder request) throws Exception {
    MockMvc mockMvc = mockMvc();
    MvcResult result = mockMvc.perform(request).andReturn();
    MockResponse response = result.getResponse();
    assertThat(response.getStatus()).isEqualTo(HttpStatus.OK.value());
    assertThat(response.getContentType()).isEqualTo(MediaType.TEXT_HTML_VALUE);
    return response.getContentAsString();
  }

  private MockHttpRequestBuilder matchingRequest() {
    return matchingRequest("");
  }

  private MockHttpRequestBuilder matchingRequest(String contextPath) {
    DefaultCsrfToken token = new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "CSRF_TOKEN");
    return get(contextPath + "/webauthn/register")
            .requestAttr(CsrfToken.class.getName(), token);
  }

  private MockMvc mockMvc() {
    ForwardedHeaderFilter forwarded = new ForwardedHeaderFilter(false);
    forwarded.setUseForwardedPrefix(true);
    return MockMvcBuilders.standaloneSetup(new Object())
            .addFilter(forwarded)
            .addFilter(new DefaultWebAuthnRegistrationPageGeneratingFilter(this.userEntities, this.userCredentials))
            .build();
  }

}
