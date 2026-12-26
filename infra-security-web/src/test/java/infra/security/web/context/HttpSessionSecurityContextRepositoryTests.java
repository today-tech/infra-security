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
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.Collection;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.TestAuthentication;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.Transient;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextImpl;
import infra.security.core.context.TransientSecurityContext;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.session.Session;
import infra.web.Filter;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;
import infra.web.mock.api.MockException;
import infra.web.mock.api.MockHandler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * @author Luke Taylor
 * @author Rob Winch
 */
class HttpSessionSecurityContextRepositoryTests {

  private final TestingAuthenticationToken testToken = new TestingAuthenticationToken("someone", "passwd", "ROLE_A");

  @AfterEach
  public void tearDown() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void sessionIsntCreatedIfContextDoesntChange() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    assertThat(request.getSession(false)).isNull();
    repo.saveContext(context, holder);
    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void sessionIsntCreatedIfAllowSessionCreationIsFalse() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    repo.setAllowSessionCreation(false);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    // Change context
    context.setAuthentication(this.testToken);
    repo.saveContext(context, holder);
    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void loadContextWhenNullResponse() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockServerHttpExchange holder = new MockServerHttpExchange(request);
    assertThat(repo.loadContext(holder)).isEqualTo(SecurityContextHolder.createEmptyContext());
  }

  @Test
  public void loadContextHttpServletRequestWhenNotSavedThenEmptyContextReturned() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockServerHttpExchange request = new MockServerHttpExchange();
    assertThat(repo.loadDeferredContext(request).get()).isEqualTo(SecurityContextHolder.createEmptyContext());
  }

  @Test
  public void loadContextHttpServletRequestWhenSavedThenSavedContextReturned() {
    SecurityContextImpl expectedContext = new SecurityContextImpl(this.testToken);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    repo.saveContext(expectedContext, context);
    assertThat(repo.loadDeferredContext(context).get()).isEqualTo(expectedContext);
  }

  @Test
  public void loadContextHttpServletRequestWhenNotAccessedThenHttpSessionNotAccessed() {
    Session session = mock(Session.class);
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    request.setSession(session);
    repo.loadDeferredContext(new MockServerHttpExchange(request));
    verifyNoInteractions(session);
  }

  @Test
  public void existingContextIsSuccessFullyLoadedFromSessionAndSavedBack() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    repo.setInfraSecurityContextKey("imTheContext");
    MockRequest request = new MockRequest();
    SecurityContextHolder.getContext().setAuthentication(this.testToken);
    request.getSession().setAttribute("imTheContext", SecurityContextHolder.getContext());
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    assertThat(context).isNotNull();
    assertThat(context.getAuthentication()).isEqualTo(this.testToken);
    // Won't actually be saved as it hasn't changed, but go through the use case
    // anyway
    repo.saveContext(context, holder);
    assertThat(request.getSession().getAttribute("imTheContext")).isEqualTo(context);
  }

  // SEC-1528
  @Test
  public void saveContextCallsSetAttributeIfContextIsModifiedDirectlyDuringRequest() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    // Set up an existing authenticated context, mocking that it is in the session
    // already
    SecurityContext ctx = SecurityContextHolder.getContext();
    ctx.setAuthentication(this.testToken);
    Session session = mock(Session.class);
    given(session.getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY)).willReturn(ctx);
    request.setSession(session);
    MockServerHttpExchange holder = new MockServerHttpExchange(request, new MockResponse());
    assertThat(repo.loadContext(holder)).isSameAs(ctx);
    // Modify context contents. Same user, different role
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("someone", "passwd", "ROLE_B"));
    repo.saveContext(ctx, holder);
    // Must be called even though the value in the local VM is already the same
    verify(session).setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY, ctx);
  }

  @Test
  @Disabled
  public void saveContextWhenSaveNewContextThenOriginalContextThenOriginalContextSaved() throws Exception {
    HttpSessionSecurityContextRepository repository = new HttpSessionSecurityContextRepository();
    SecurityContextHolderFilter securityContextPersistenceFilter = new SecurityContextHolderFilter(repository);

    UserDetails original = User.withUsername("user").password("password").roles("USER").build();
    SecurityContext originalContext = createSecurityContext(original);
    UserDetails impersonate = User.withUserDetails(original).username("impersonate").build();
    SecurityContext impersonateContext = createSecurityContext(impersonate);

    MockRequest mockRequest = new MockRequest();
    MockResponse mockResponse = new MockResponse();

    Filter saveImpersonateContext = (request, chain) -> {
      SecurityContextHolder.setContext(impersonateContext);
      // ensure the response is committed to trigger save
      request.flush();
      chain.doFilter(request);
    };
    Filter saveOriginalContext = (request, chain) -> {
      SecurityContextHolder.setContext(originalContext);
      chain.doFilter(request);
    };
    MockHandler mockHandler = new MockHandler() {
      @Override
      public void service(MockRequest req, MockResponse res) throws MockException, IOException {
        res.getWriter().write("Hi");
      }
    };

    SecurityContextHolder.setContext(originalContext);
    MockFilterChain chain = new MockFilterChain(mockHandler, saveImpersonateContext, saveOriginalContext);

    securityContextPersistenceFilter.doFilter(new MockServerHttpExchange(mockRequest, mockResponse), chain);

    assertThat(mockRequest.getSession().getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY))
            .isEqualTo(originalContext);
  }

  @Test
  public void nonSecurityContextInSessionIsIgnored() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    SecurityContextHolder.getContext().setAuthentication(this.testToken);
    request.getSession()
            .setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY,
                    "NotASecurityContextInstance");
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    assertThat(context).isNotNull();
    assertThat(context.getAuthentication()).isNull();
  }

  @Test
  public void sessionIsCreatedAndContextStoredWhenContextChanges() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    assertThat(request.getSession(false)).isNull();
    // Simulate authentication during the request
    context.setAuthentication(this.testToken);
    repo.saveContext(context, holder);
    assertThat(request.getSession(false)).isNotNull();
    assertThat(request.getSession().getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY))
            .isEqualTo(context);
  }

  @Test
  public void flushBufferCausesEarlySaveOfContext() throws Exception {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    repo.setInfraSecurityContextKey("imTheContext");
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContextHolder.setContext(repo.loadContext(holder));
    SecurityContextHolder.getContext().setAuthentication(this.testToken);
    holder.flush();
    assertThat(request.getSession().getAttribute("imTheContext")).isEqualTo(SecurityContextHolder.getContext());
    repo.saveContext(SecurityContextHolder.getContext(), holder);
    // Check it's still the same
    assertThat(request.getSession().getAttribute("imTheContext")).isEqualTo(SecurityContextHolder.getContext());
  }

  @Test
  public void outputStreamFlushCausesEarlySaveOfContext() throws Exception {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    repo.setInfraSecurityContextKey("imTheContext");
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContextHolder.setContext(repo.loadContext(holder));
    SecurityContextHolder.getContext().setAuthentication(this.testToken);
    holder.getOutputStream().flush();
    assertThat(request.getSession().getAttribute("imTheContext")).isEqualTo(SecurityContextHolder.getContext());
    repo.saveContext(SecurityContextHolder.getContext(), holder);
    // Check it's still the same
    assertThat(request.getSession().getAttribute("imTheContext")).isEqualTo(SecurityContextHolder.getContext());
  }

  @Test
  public void outputStreamCloseCausesEarlySaveOfContext() throws Exception {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    repo.setInfraSecurityContextKey("imTheContext");
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContextHolder.setContext(repo.loadContext(holder));
    SecurityContextHolder.getContext().setAuthentication(this.testToken);
    holder.getOutputStream().close();
    assertThat(request.getSession().getAttribute("imTheContext")).isEqualTo(SecurityContextHolder.getContext());
    repo.saveContext(SecurityContextHolder.getContext(), holder);
    // Check it's still the same
    assertThat(request.getSession().getAttribute("imTheContext")).isEqualTo(SecurityContextHolder.getContext());
  }

  @Test
  public void contextIsRemovedFromSessionIfCurrentContextIsEmpty() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    repo.setInfraSecurityContextKey("imTheContext");
    MockRequest request = new MockRequest();
    SecurityContext ctxInSession = SecurityContextHolder.createEmptyContext();
    ctxInSession.setAuthentication(this.testToken);
    request.getSession().setAttribute("imTheContext", ctxInSession);
    MockServerHttpExchange holder = new MockServerHttpExchange(request, new MockResponse());
    repo.loadContext(holder);
    // Save an empty context
    repo.saveContext(SecurityContextHolder.getContext(), holder);
    assertThat(request.getSession().getAttribute("imTheContext")).isNull();
  }

  @Test
  public void logoutInvalidateSessionFalseFails() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    SecurityContext ctxInSession = SecurityContextHolder.createEmptyContext();
    ctxInSession.setAuthentication(this.testToken);
    request.getSession()
            .setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY, ctxInSession);
    MockServerHttpExchange holder = new MockServerHttpExchange(request, new MockResponse());
    repo.loadContext(holder);
    ctxInSession.setAuthentication(null);
    repo.saveContext(ctxInSession, holder);
    assertThat(request.getSession().getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY))
            .isNull();
  }

  @Test
  public void setTrustResolverNull() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    assertThatIllegalArgumentException().isThrownBy(() -> repo.setTrustResolver(null));
  }

  @Test
  public void standardResponseWorks() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    SecurityContext context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(this.testToken);
    repo.saveContext(context, new MockServerHttpExchange(request, response));
    assertThat(request.getSession(false)).isNotNull();
    assertThat(request.getSession().getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY))
            .isEqualTo(context);
  }

  @Test
  public void saveContextWhenTransientSecurityContextThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SecurityContext transientSecurityContext = new TransientSecurityContext();
    Authentication authentication = TestAuthentication.authenticatedUser();
    transientSecurityContext.setAuthentication(authentication);
    repo.saveContext(transientSecurityContext, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void saveContextWhenTransientSecurityContextSubclassThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SecurityContext transientSecurityContext = new TransientSecurityContext() {
    };
    Authentication authentication = TestAuthentication.authenticatedUser();
    transientSecurityContext.setAuthentication(authentication);
    repo.saveContext(transientSecurityContext, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void saveContextWhenTransientSecurityContextAndSessionExistsThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    request.getSession(); // ensure the session exists
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SecurityContext transientSecurityContext = new TransientSecurityContext();
    Authentication authentication = TestAuthentication.authenticatedUser();
    transientSecurityContext.setAuthentication(authentication);
    repo.saveContext(transientSecurityContext, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session.getAttributeNames()).isEmpty();
  }

  @Test
  public void saveContextWhenTransientSecurityContextWithCustomAnnotationThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SecurityContext transientSecurityContext = new TransientSecurityContext();
    Authentication authentication = TestAuthentication.authenticatedUser();
    transientSecurityContext.setAuthentication(authentication);
    repo.saveContext(transientSecurityContext, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void saveContextWhenTransientAuthenticationThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SomeTransientAuthentication authentication = new SomeTransientAuthentication();
    context.setAuthentication(authentication);
    repo.saveContext(context, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void saveContextWhenTransientAuthenticationSubclassThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SomeTransientAuthenticationSubclass authentication = new SomeTransientAuthenticationSubclass();
    context.setAuthentication(authentication);
    repo.saveContext(context, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void saveContextWhenTransientAuthenticationAndSessionExistsThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    request.getSession(); // ensure the session exists
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SomeTransientAuthentication authentication = new SomeTransientAuthentication();
    context.setAuthentication(authentication);
    repo.saveContext(context, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session.getAttributeNames()).isEmpty();
  }

  @Test
  public void saveContextWhenTransientAuthenticationWithCustomAnnotationThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SecurityContext context = repo.loadContext(holder);
    SomeOtherTransientAuthentication authentication = new SomeOtherTransientAuthentication();
    context.setAuthentication(authentication);
    repo.saveContext(context, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session).isNull();
  }

  // gh-8947
  @Test
  public void saveContextWhenSecurityContextAuthenticationUpdatedToNullThenSkipped() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange holder = new MockServerHttpExchange(request, response);
    SomeOtherTransientAuthentication authentication = new SomeOtherTransientAuthentication();
    repo.loadContext(holder);
    SecurityContext context = mock(SecurityContext.class);
    given(context.getAuthentication()).willReturn(authentication).willReturn(null);
    repo.saveContext(context, holder);
    MockSession session = (MockSession) request.getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void saveContextWhenSecurityContextEmptyThenRemoveAttributeFromSession() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    SecurityContext emptyContext = SecurityContextHolder.createEmptyContext();
    MockSession session = (MockSession) request.getSession(true);
    session.setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY, emptyContext);
    repo.saveContext(emptyContext, new MockServerHttpExchange(request, response));
    Object attributeAfterSave = session
            .getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY);
    assertThat(attributeAfterSave).isNull();
  }

  @Test
  public void saveContextWhenSecurityContextEmptyAndNoSessionThenDoesNotCreateSession() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    SecurityContext emptyContext = SecurityContextHolder.createEmptyContext();
    repo.saveContext(emptyContext, new MockServerHttpExchange(request, response));
    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void saveContextWhenSecurityContextThenSaveInSession() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    SecurityContext context = createSecurityContext(PasswordEncodedUser.user());
    repo.saveContext(context, new MockServerHttpExchange(request, response));
    Object savedContext = request.getSession()
            .getAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY);
    assertThat(savedContext).isEqualTo(context);
  }

  @Test
  public void saveContextWhenTransientAuthenticationThenDoNotSave() {
    HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    SecurityContext context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(new SomeTransientAuthentication());
    repo.saveContext(context, new MockServerHttpExchange(request, response));
    assertThat(request.getSession(false)).isNull();
  }

  private SecurityContext createSecurityContext(UserDetails userDetails) {
    UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.authenticated(userDetails,
            userDetails.getPassword(), userDetails.getAuthorities());
    SecurityContext securityContext = new SecurityContextImpl(token);
    return securityContext;
  }

  @Transient
  private static class SomeTransientAuthentication extends AbstractAuthenticationToken {

    SomeTransientAuthentication() {
      super((Collection<? extends GrantedAuthority>) null);
    }

    @Override
    public Object getCredentials() {
      return null;
    }

    @Override
    public Object getPrincipal() {
      return null;
    }

  }

  private static class SomeTransientAuthenticationSubclass extends SomeTransientAuthentication {

  }

  @Target(ElementType.TYPE)
  @Retention(RetentionPolicy.RUNTIME)
  @Transient
  public @interface TestTransientAuthentication {

  }

  @TestTransientAuthentication
  private static class SomeOtherTransientAuthentication extends AbstractAuthenticationToken {

    SomeOtherTransientAuthentication() {
      super((Collection<? extends GrantedAuthority>) null);
    }

    @Override
    public Object getCredentials() {
      return null;
    }

    @Override
    public Object getPrincipal() {
      return null;
    }

  }

}
