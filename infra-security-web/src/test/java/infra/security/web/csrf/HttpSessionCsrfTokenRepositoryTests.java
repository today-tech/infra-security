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

package infra.security.web.csrf;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static infra.security.web.csrf.CsrfTokenAssert.assertThatCsrfToken;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 *
 */
public class HttpSessionCsrfTokenRepositoryTests {

  private MockRequest request;

  private MockResponse response;

  private CsrfToken token;

  private HttpSessionCsrfTokenRepository repo;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.repo = new HttpSessionCsrfTokenRepository();
  }

  @Test
  public void generateToken() {
    this.token = this.repo.generateToken(new MockServerHttpExchange(request));
    assertThat(this.token.getParameterName()).isEqualTo("_csrf");
    assertThat(this.token.getToken()).isNotEmpty();
    CsrfToken loadedToken = this.repo.loadToken(new MockServerHttpExchange(request));
    assertThat(loadedToken).isNull();
  }

  @Test
  public void generateCustomParameter() {
    String paramName = "_csrf";
    this.repo.setParameterName(paramName);
    this.token = this.repo.generateToken(new MockServerHttpExchange(request));
    assertThat(this.token.getParameterName()).isEqualTo(paramName);
    assertThat(this.token.getToken()).isNotEmpty();
  }

  @Test
  public void generateCustomHeader() {
    String headerName = "CSRF";
    this.repo.setHeaderName(headerName);
    this.token = this.repo.generateToken(new MockServerHttpExchange(request, response));
    assertThat(this.token.getHeaderName()).isEqualTo(headerName);
    assertThat(this.token.getToken()).isNotEmpty();
  }

  @Test
  public void loadTokenNull() {
    assertThat(this.repo.loadToken(new MockServerHttpExchange(request, response))).isNull();
    assertThat(this.request.getSession(false)).isNull();
  }

  @Test
  public void loadTokenNullWhenSessionExists() {
    this.request.getSession();
    assertThat(this.repo.loadToken(new MockServerHttpExchange(request, response))).isNull();
  }

  @Test
  public void loadDeferredTokenWhenDoesNotExistThenGeneratedAndSaved() {
    DeferredCsrfToken deferredCsrfToken = this.repo.loadDeferredToken(new MockServerHttpExchange(request, response));
    CsrfToken csrfToken = deferredCsrfToken.get();
    assertThat(csrfToken).isNotNull();
    assertThat(deferredCsrfToken.isGenerated()).isTrue();
    String attrName = this.request.getSession().attributeNames().iterator().next();
    assertThatCsrfToken(this.request.getSession().getAttribute(attrName)).isEqualTo(csrfToken);
  }

  @Test
  public void loadDeferredTokenWhenExistsThenLoaded() {
    CsrfToken tokenToSave = new DefaultCsrfToken("123", "abc", "def");
    this.repo.saveToken(tokenToSave, new MockServerHttpExchange(request, response));
    DeferredCsrfToken deferredCsrfToken = this.repo.loadDeferredToken(new MockServerHttpExchange(request, response));
    CsrfToken csrfToken = deferredCsrfToken.get();
    assertThatCsrfToken(csrfToken).isEqualTo(tokenToSave);
    assertThat(deferredCsrfToken.isGenerated()).isFalse();
  }

  @Test
  public void saveToken() {
    CsrfToken tokenToSave = new DefaultCsrfToken("123", "abc", "def");
    this.repo.saveToken(tokenToSave, new MockServerHttpExchange(request, response));
    String attrName = this.request.getSession().attributeNames().iterator().next();
    CsrfToken loadedToken = (CsrfToken) this.request.getSession().getAttribute(attrName);
    assertThat(loadedToken).isEqualTo(tokenToSave);
  }

  @Test
  public void saveTokenCustomSessionAttribute() {
    CsrfToken tokenToSave = new DefaultCsrfToken("123", "abc", "def");
    String sessionAttributeName = "custom";
    this.repo.setSessionAttributeName(sessionAttributeName);
    this.repo.saveToken(tokenToSave, new MockServerHttpExchange(request, response));
    CsrfToken loadedToken = (CsrfToken) this.request.getSession().getAttribute(sessionAttributeName);
    assertThat(loadedToken).isEqualTo(tokenToSave);
  }

  @Test
  public void saveTokenNullToken() {
    saveToken();
    this.repo.saveToken(null, new MockServerHttpExchange(request, response));
    assertThat(this.request.getSession().attributeNames().iterator().hasNext()).isFalse();
  }

  @Test
  public void saveTokenNullTokenWhenSessionNotExists() {
    this.repo.saveToken(null, new MockServerHttpExchange(request, response));
    assertThat(this.request.getSession(false)).isNull();
  }

  @Test
  public void setSessionAttributeNameEmpty() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.repo.setSessionAttributeName(""));
  }

  @Test
  public void setSessionAttributeNameNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.repo.setSessionAttributeName(null));
  }

  @Test
  public void setParameterNameEmpty() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.repo.setParameterName(""));
  }

  @Test
  public void setParameterNameNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.repo.setParameterName(null));
  }

}
