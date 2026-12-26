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

package infra.security.web.context;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.http.HttpStatus;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class SaveContextOnUpdateOrErrorResponseWrapperTests {

  @Mock
  private SecurityContext securityContext;

  private MockResponse response;

  private MockServerHttpExchange httpContext;

  private SaveContextOnUpdateOrErrorResponseWrapperStub wrappedResponse;

  @BeforeEach
  public void setUp() {
    this.response = new MockResponse();
    httpContext = new MockServerHttpExchange(new MockRequest(), this.response);
    this.wrappedResponse = new SaveContextOnUpdateOrErrorResponseWrapperStub(httpContext, true);
    SecurityContextHolder.setContext(this.securityContext);
  }

  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void sendErrorSavesSecurityContext() throws Exception {
    int error = HttpStatus.FORBIDDEN.value();
    this.wrappedResponse.sendError(error);
    httpContext.flush();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
    assertThat(this.response.getStatus()).isEqualTo(error);
  }

  @Test
  public void sendErrorSkipsSaveSecurityContextDisables() throws Exception {
    final int error = HttpStatus.FORBIDDEN.value();
    this.wrappedResponse.sendError(error);
    assertThat(this.wrappedResponse.securityContext).isNull();
    assertThat(this.response.getStatus()).isEqualTo(error);
  }

  @Test
  public void sendErrorWithMessageSavesSecurityContext() throws Exception {
    int error = HttpStatus.FORBIDDEN.value();
    String message = "Forbidden";
    this.wrappedResponse.sendError(error, message);
    httpContext.flush();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
    assertThat(this.response.getStatus()).isEqualTo(error);
    assertThat(this.response.getErrorMessage()).isEqualTo(message);
  }

  @Test
  public void sendErrorWithMessageSkipsSaveSecurityContextDisables() throws Exception {
    final int error = HttpStatus.FORBIDDEN.value();
    final String message = "Forbidden";
    this.wrappedResponse.sendError(error, message);
    assertThat(this.wrappedResponse.securityContext).isNull();
    assertThat(this.response.getStatus()).isEqualTo(error);
    assertThat(this.response.getErrorMessage()).isEqualTo(message);
  }

  @Test
  public void sendRedirectSavesSecurityContext() throws Exception {
    String url = "/location";
    this.wrappedResponse.sendRedirect(url);
    httpContext.flush();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
    assertThat(this.response.getRedirectedUrl()).isEqualTo(url);
  }

  @Test
  public void sendRedirectSkipsSaveSecurityContextDisables() throws Exception {
    final String url = "/location";
    this.wrappedResponse.sendRedirect(url);
    assertThat(this.wrappedResponse.securityContext).isNull();
    assertThat(this.response.getRedirectedUrl()).isEqualTo(url);
  }

  @Test
  public void outputFlushSavesSecurityContext() throws Exception {
    this.wrappedResponse.getOutputStream().flush();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
  }

  @Test
  public void outputCloseSavesSecurityContext() throws Exception {
    this.wrappedResponse.getOutputStream().close();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
  }

  @Test
  public void writerFlushSavesSecurityContext() throws Exception {
    this.wrappedResponse.getWriter().flush();
    httpContext.flush();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
  }

  @Test
  public void writerFlushSkipsSaveSecurityContextDisables() throws Exception {
    this.wrappedResponse.getWriter().flush();
    assertThat(this.wrappedResponse.securityContext).isNull();
  }

  @Test
  public void writerCloseSavesSecurityContext() throws Exception {
    this.wrappedResponse.getWriter().close();
    httpContext.flush();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
  }

  @Test
  public void writerCloseSkipsSaveSecurityContextDisables() throws Exception {
    this.wrappedResponse.getWriter().close();
    assertThat(this.wrappedResponse.securityContext).isNull();
  }

  @Test
  public void flushBufferSavesSecurityContext() throws Exception {
    this.wrappedResponse.flush();
    assertThat(this.wrappedResponse.securityContext).isEqualTo(this.securityContext);
  }

  private static class SaveContextOnUpdateOrErrorResponseWrapperStub
          extends SaveContextOnUpdateOrErrorResponseWrapper {

    private SecurityContext securityContext;

    SaveContextOnUpdateOrErrorResponseWrapperStub(ServerHttpExchange response, boolean disableUrlRewriting) {
      super(response);
    }

    @Override
    protected void saveContext(SecurityContext context) {
      this.securityContext = context;
    }

  }

}
