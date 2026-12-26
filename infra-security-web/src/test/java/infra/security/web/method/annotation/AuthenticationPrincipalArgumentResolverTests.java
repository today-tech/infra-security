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

package infra.security.web.method.annotation;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.reflect.Method;

import infra.core.annotation.AliasFor;
import infra.core.annotation.AnnotatedMethod;
import infra.expression.BeanResolver;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.util.ReflectionUtils;
import infra.web.handler.method.HandlerParameter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.mock;
import static org.mockito.BDDMockito.verify;

/**
 * @author Rob Winch
 *
 */
public class AuthenticationPrincipalArgumentResolverTests {

  private BeanResolver beanResolver;

  private Object expectedPrincipal;

  private AuthenticationPrincipalArgumentResolver resolver;

  @BeforeEach
  public void setup() {
    this.beanResolver = mock(BeanResolver.class);
    this.resolver = new AuthenticationPrincipalArgumentResolver();
    this.resolver.setBeanResolver(this.beanResolver);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void supportsParameterNoAnnotation() {
    assertThat(this.resolver.supportsParameter(showUserNoAnnotation())).isFalse();
  }

  @Test
  public void supportsParameterAnnotation() {
    assertThat(this.resolver.supportsParameter(showUserAnnotationObject())).isTrue();
  }

  @Test
  public void supportsParameterCustomAnnotation() {
    assertThat(this.resolver.supportsParameter(showUserCustomAnnotation())).isTrue();
  }

  @Test
  public void resolveArgumentNullAuthentication() throws Exception {
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationString())).isNull();
  }

  @Test
  public void resolveArgumentNullPrincipal() throws Exception {
    setAuthenticationPrincipal(null);
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationString())).isNull();
  }

  @Test
  public void resolveArgumentString() throws Exception {
    setAuthenticationPrincipal("john");
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationString()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentPrincipalStringOnObject() throws Exception {
    setAuthenticationPrincipal("john");
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationObject()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentUserDetails() throws Exception {
    setAuthenticationPrincipal(new User("user", "password", AuthorityUtils.createAuthorityList("ROLE_USER")));
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationUserDetails()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentCustomUserPrincipal() throws Exception {
    setAuthenticationPrincipal(new CustomUserPrincipal());
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationCustomUserPrincipal()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentCustomAnnotation() throws Exception {
    setAuthenticationPrincipal(new CustomUserPrincipal());
    assertThat(this.resolver.resolveArgument(null, showUserCustomAnnotation()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentSpel() throws Exception {
    CustomUserPrincipal principal = new CustomUserPrincipal();
    setAuthenticationPrincipal(principal);
    this.expectedPrincipal = principal.property;
    assertThat(this.resolver.resolveArgument(null, showUserSpel())).isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentSpelBean() throws Exception {
    CustomUserPrincipal principal = new CustomUserPrincipal();
    setAuthenticationPrincipal(principal);
    given(this.beanResolver.resolve(any(), eq("test"))).willReturn(principal.property);
    this.expectedPrincipal = principal.property;
    assertThat(this.resolver.resolveArgument(null, showUserSpelBean()))
            .isEqualTo(this.expectedPrincipal);
    verify(this.beanResolver).resolve(any(), eq("test"));
  }

  @Test
  public void resolveArgumentSpelCopy() throws Exception {
    CopyUserPrincipal principal = new CopyUserPrincipal("property");
    setAuthenticationPrincipal(principal);
    Object resolveArgument = this.resolver.resolveArgument(null, showUserSpelCopy());
    assertThat(resolveArgument).isEqualTo(principal);
    assertThat(resolveArgument).isNotSameAs(principal);
  }

  @Test
  public void resolveArgumentSpelPrimitive() throws Exception {
    CustomUserPrincipal principal = new CustomUserPrincipal();
    setAuthenticationPrincipal(principal);
    this.expectedPrincipal = principal.id;
    assertThat(this.resolver.resolveArgument(null, showUserSpelPrimitive()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentNullOnInvalidType() throws Exception {
    setAuthenticationPrincipal(new CustomUserPrincipal());
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationString())).isNull();
  }

  @Test
  public void resolveArgumentErrorOnInvalidType() throws Exception {
    setAuthenticationPrincipal(new CustomUserPrincipal());
    assertThatExceptionOfType(ClassCastException.class)
            .isThrownBy(() -> this.resolver.resolveArgument(null, showUserAnnotationErrorOnInvalidType()));
  }

  @Test
  public void resolveArgumentCustomserErrorOnInvalidType() throws Exception {
    setAuthenticationPrincipal(new CustomUserPrincipal());
    assertThatExceptionOfType(ClassCastException.class).isThrownBy(() -> this.resolver
            .resolveArgument(null, showUserAnnotationCurrentUserErrorOnInvalidType()));
  }

  @Test
  public void resolveArgumentObject() throws Exception {
    setAuthenticationPrincipal(new Object());
    assertThat(this.resolver.resolveArgument(null, showUserAnnotationObject()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentCustomMetaAnnotation() throws Exception {
    CustomUserPrincipal principal = new CustomUserPrincipal();
    setAuthenticationPrincipal(principal);
    this.expectedPrincipal = principal.id;
    assertThat(this.resolver.resolveArgument(null, showUserCustomMetaAnnotation()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentCustomMetaAnnotationTpl() throws Exception {
    CustomUserPrincipal principal = new CustomUserPrincipal();
    setAuthenticationPrincipal(principal);
    this.resolver.setTemplateDefaults(new AnnotationTemplateExpressionDefaults());
    this.expectedPrincipal = principal.id;
    assertThat(this.resolver.resolveArgument(null, showUserCustomMetaAnnotationTpl()))
            .isEqualTo(this.expectedPrincipal);
  }

  @Test
  public void resolveArgumentWhenAliasForOnInterfaceThenInherits() throws Exception {
    CustomUserPrincipal principal = new CustomUserPrincipal();
    setAuthenticationPrincipal(principal);
    assertThat(this.resolver.resolveArgument(null, showUserNoConcreteAnnotation()))
            .isEqualTo(principal.property);
  }

  private HandlerParameter showUserNoAnnotation() {
    return getMethodParameter("showUserNoAnnotation", String.class);
  }

  private HandlerParameter showUserNoConcreteAnnotation() {
    return getMethodParameter("showUserNoConcreteAnnotation", String.class);
  }

  private HandlerParameter showUserAnnotationString() {
    return getMethodParameter("showUserAnnotation", String.class);
  }

  private HandlerParameter showUserAnnotationErrorOnInvalidType() {
    return getMethodParameter("showUserAnnotationErrorOnInvalidType", String.class);
  }

  private HandlerParameter showUserAnnotationCurrentUserErrorOnInvalidType() {
    return getMethodParameter("showUserAnnotationCurrentUserErrorOnInvalidType", String.class);
  }

  private HandlerParameter showUserAnnotationUserDetails() {
    return getMethodParameter("showUserAnnotation", UserDetails.class);
  }

  private HandlerParameter showUserAnnotationCustomUserPrincipal() {
    return getMethodParameter("showUserAnnotation", CustomUserPrincipal.class);
  }

  private HandlerParameter showUserCustomAnnotation() {
    return getMethodParameter("showUserCustomAnnotation", CustomUserPrincipal.class);
  }

  private HandlerParameter showUserSpel() {
    return getMethodParameter("showUserSpel", String.class);
  }

  private HandlerParameter showUserSpelBean() {
    return getMethodParameter("showUserSpelBean", String.class);
  }

  private HandlerParameter showUserSpelCopy() {
    return getMethodParameter("showUserSpelCopy", CopyUserPrincipal.class);
  }

  private HandlerParameter showUserSpelPrimitive() {
    return getMethodParameter("showUserSpelPrimitive", int.class);
  }

  private HandlerParameter showUserAnnotationObject() {
    return getMethodParameter("showUserAnnotation", Object.class);
  }

  private HandlerParameter showUserCustomMetaAnnotation() {
    return getMethodParameter("showUserCustomMetaAnnotation", int.class);
  }

  private HandlerParameter showUserCustomMetaAnnotationTpl() {
    return getMethodParameter("showUserCustomMetaAnnotationTpl", int.class);
  }

  private HandlerParameter getMethodParameter(String methodName, Class<?>... paramTypes) {
    Method method = ReflectionUtils.findMethod(TestController.class, methodName, paramTypes);
    return new HandlerParameter(new AnnotatedMethod(method).getParameters()[0]);
  }

  private void setAuthenticationPrincipal(Object principal) {
    this.expectedPrincipal = principal;
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken(this.expectedPrincipal, "password", "ROLE_USER"));
  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @AuthenticationPrincipal
  static @interface CurrentUser {

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @AuthenticationPrincipal(errorOnInvalidType = true)
  static @interface CurrentUserErrorOnInvalidType {

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @AuthenticationPrincipal
  @interface Property {

    @AliasFor(attribute = "expression", annotation = AuthenticationPrincipal.class)
    String value() default "id";

  }

  @Retention(RetentionPolicy.RUNTIME)
  @AuthenticationPrincipal
  public @interface CurrentUser2 {

    @AliasFor(annotation = AuthenticationPrincipal.class)
    String expression() default "";

  }

  @Retention(RetentionPolicy.RUNTIME)
  @AuthenticationPrincipal(expression = "principal.{property}")
  public @interface CurrentUser3 {

    String property() default "";

  }

  public interface TestInterface {

    void showUserNoConcreteAnnotation(@Property("property") String property);

  }

  public static class TestController implements TestInterface {

    public void showUserNoAnnotation(String user) {
    }

    @Override
    public void showUserNoConcreteAnnotation(String user) {

    }

    public void showUserAnnotation(@AuthenticationPrincipal String user) {
    }

    public void showUserAnnotationErrorOnInvalidType(
            @AuthenticationPrincipal(errorOnInvalidType = true) String user) {
    }

    public void showUserAnnotationCurrentUserErrorOnInvalidType(@CurrentUserErrorOnInvalidType String user) {
    }

    public void showUserAnnotation(@AuthenticationPrincipal UserDetails user) {
    }

    public void showUserAnnotation(@AuthenticationPrincipal CustomUserPrincipal user) {
    }

    public void showUserCustomAnnotation(@CurrentUser CustomUserPrincipal user) {
    }

    public void showUserCustomMetaAnnotation(@CurrentUser2(expression = "principal.id") int userId) {
    }

    public void showUserCustomMetaAnnotationTpl(@CurrentUser3(property = "id") int userId) {
    }

    public void showUserAnnotation(@AuthenticationPrincipal Object user) {
    }

    public void showUserSpel(@AuthenticationPrincipal(expression = "property") String user) {
    }

    public void showUserSpelBean(@AuthenticationPrincipal(expression = "@test") String user) {
    }

    public void showUserSpelCopy(@AuthenticationPrincipal(
            expression = "new infra.security.web.method.annotation.AuthenticationPrincipalArgumentResolverTests$CopyUserPrincipal(#this)") CopyUserPrincipal user) {
    }

    public void showUserSpelPrimitive(@AuthenticationPrincipal(expression = "id") int id) {
    }

  }

  static class CustomUserPrincipal {

    public final String property = "property";

    public final int id = 1;

    public Object getPrincipal() {
      return this;
    }

  }

  public static class CopyUserPrincipal {

    public final String property;

    public CopyUserPrincipal(String property) {
      this.property = property;
    }

    public CopyUserPrincipal(CopyUserPrincipal toCopy) {
      this.property = toCopy.property;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (obj == null) {
        return false;
      }
      if (getClass() != obj.getClass()) {
        return false;
      }
      CopyUserPrincipal other = (CopyUserPrincipal) obj;
      if (this.property == null) {
        if (other.property != null) {
          return false;
        }
      }
      else if (!this.property.equals(other.property)) {
        return false;
      }
      return true;
    }

    @Override
    public int hashCode() {
      final int prime = 31;
      int result = 1;
      result = prime * result + ((this.property == null) ? 0 : this.property.hashCode());
      return result;
    }

  }

}
