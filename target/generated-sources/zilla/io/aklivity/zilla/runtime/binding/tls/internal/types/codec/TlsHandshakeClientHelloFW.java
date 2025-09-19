// TODO: license
package io.aklivity.zilla.runtime.binding.tls.internal.types.codec;

import io.aklivity.zilla.runtime.binding.tls.internal.types.ArrayFW;
import io.aklivity.zilla.runtime.binding.tls.internal.types.Flyweight;
import io.aklivity.zilla.runtime.binding.tls.internal.types.OctetsFW;
import java.util.function.Consumer;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;

public final class TlsHandshakeClientHelloFW extends Flyweight {
  public static final int FIELD_OFFSET_VERSION = 0;

  public static final int FIELD_OFFSET_RANDOM = 0;

  public static final int FIELD_OFFSET_SESSION = 0;

  public static final int FIELD_OFFSET_SUITES = 0;

  public static final int FIELD_OFFSET_METHODS = 0;

  private final TlsProtocolVersionFW versionRO = new TlsProtocolVersionFW();

  private final OctetsFW randomRO = new OctetsFW();

  private final TlsSessionIdFW sessionRO = new TlsSessionIdFW();

  private final TlsCipherSuitesFW suitesRO = new TlsCipherSuitesFW();

  private final TlsCompressionMethodsFW methodsRO = new TlsCompressionMethodsFW();

  public TlsProtocolVersionFW version() {
    return versionRO;
  }

  public OctetsFW random() {
    return randomRO;
  }

  public TlsSessionIdFW session() {
    return sessionRO;
  }

  public TlsCipherSuitesFW suites() {
    return suitesRO;
  }

  public TlsCompressionMethodsFW methods() {
    return methodsRO;
  }

  @Override
  public TlsHandshakeClientHelloFW wrap(DirectBuffer buffer, int offset, int maxLimit) {
    super.wrap(buffer, offset, maxLimit);
    versionRO.wrap(buffer, offset + FIELD_OFFSET_VERSION, maxLimit);
    randomRO.wrap(buffer, versionRO.limit() + FIELD_OFFSET_RANDOM, versionRO.limit() + FIELD_OFFSET_RANDOM + 32);
    sessionRO.wrap(buffer, randomRO.limit() + FIELD_OFFSET_SESSION, maxLimit);
    suitesRO.wrap(buffer, sessionRO.limit() + FIELD_OFFSET_SUITES, maxLimit);
    methodsRO.wrap(buffer, suitesRO.limit() + FIELD_OFFSET_METHODS, maxLimit);
    checkLimit(limit(), maxLimit);
    return this;
  }

  @Override
  public TlsHandshakeClientHelloFW tryWrap(DirectBuffer buffer, int offset, int maxLimit) {
    if (null == super.tryWrap(buffer, offset, maxLimit)) {
      return null;
    }
    if (null == versionRO.tryWrap(buffer, offset + FIELD_OFFSET_VERSION, maxLimit)) {
      return null;
    }
    int limit;
    limit = versionRO.limit() + FIELD_OFFSET_RANDOM + 32;
    if (limit > maxLimit || null == randomRO.tryWrap(buffer, versionRO.limit() + FIELD_OFFSET_RANDOM, limit)) {
      return null;
    }
    if (null == sessionRO.tryWrap(buffer, randomRO.limit() + FIELD_OFFSET_SESSION, maxLimit)) {
      return null;
    }
    if (null == suitesRO.tryWrap(buffer, sessionRO.limit() + FIELD_OFFSET_SUITES, maxLimit)) {
      return null;
    }
    if (null == methodsRO.tryWrap(buffer, suitesRO.limit() + FIELD_OFFSET_METHODS, maxLimit)) {
      return null;
    }
    if (limit() > maxLimit) {
      return null;
    }
    return this;
  }

  @Override
  public int limit() {
    return methodsRO.limit();
  }

  @Override
  public String toString() {
    return String.format("TLS_HANDSHAKE_CLIENT_HELLO [version=%s, random=%s, session=%s, suites=%s, methods=%s]", version(), random(), session(), suites(), methods());
  }

  public static final class Builder extends Flyweight.Builder<TlsHandshakeClientHelloFW> {
    private static final int INDEX_VERSION = 0;

    private static final int INDEX_RANDOM = 1;

    private static final int INDEX_SESSION = 2;

    private static final int INDEX_SUITES = 3;

    private static final int INDEX_METHODS = 4;

    private static final int FIELD_COUNT = 5;

    private final TlsProtocolVersionFW.Builder versionRW = new TlsProtocolVersionFW.Builder();

    private final OctetsFW.Builder randomRW = new OctetsFW.Builder();

    private final TlsSessionIdFW.Builder sessionRW = new TlsSessionIdFW.Builder();

    private final TlsCipherSuitesFW.Builder suitesRW = new TlsCipherSuitesFW.Builder();

    private final TlsCompressionMethodsFW.Builder methodsRW = new TlsCompressionMethodsFW.Builder();

    private int lastFieldSet = -1;

    public Builder() {
      super(new TlsHandshakeClientHelloFW());
    }

    public Builder version(Consumer<TlsProtocolVersionFW.Builder> mutator) {
      assert lastFieldSet == INDEX_VERSION - 1;
      TlsProtocolVersionFW.Builder versionRW = this.versionRW.wrap(buffer(), limit(), maxLimit());
      mutator.accept(versionRW);
      limit(versionRW.build().limit());
      lastFieldSet = INDEX_VERSION;
      return this;
    }

    public Builder version(TlsProtocolVersionFW field) {
      assert lastFieldSet == INDEX_VERSION - 1;
      int newLimit = limit() + field.sizeof();
      checkLimit(newLimit, maxLimit());
      buffer().putBytes(limit(), field.buffer(), field.offset(), field.sizeof());
      limit(newLimit);
      lastFieldSet = INDEX_VERSION;
      return this;
    }

    private OctetsFW.Builder random() {
      if (lastFieldSet < INDEX_VERSION) {
        version(b -> { });
      }
      assert lastFieldSet == INDEX_RANDOM - 1;
      int newLimit = limit() + 32;
      checkLimit(newLimit, maxLimit());
      return randomRW.wrap(buffer(), limit(), newLimit);
    }

    public Builder random(OctetsFW value) {
      OctetsFW.Builder randomRW = random();
      randomRW.set(value);
      int expectedLimit = randomRW.maxLimit();
      int actualLimit = randomRW.build().limit();
      if (actualLimit != expectedLimit) {
        throw new IllegalStateException(String.format("%d instead of %d bytes have been set for field \"random\"", actualLimit - limit(), expectedLimit - limit()));
      }
      limit(randomRW.maxLimit());
      lastFieldSet = INDEX_RANDOM;
      return this;
    }

    public Builder random(Consumer<OctetsFW.Builder> mutator) {
      OctetsFW.Builder randomRW = random();
      mutator.accept(randomRW);
      int expectedLimit = randomRW.maxLimit();
      int actualLimit = randomRW.build().limit();
      if (actualLimit != expectedLimit) {
        throw new IllegalStateException(String.format("%d instead of %d bytes have been set for field \"random\"", actualLimit - limit(), expectedLimit - limit()));
      }
      limit(randomRW.maxLimit());
      lastFieldSet = INDEX_RANDOM;
      return this;
    }

    public Builder random(DirectBuffer buffer, int offset, int length) {
      OctetsFW.Builder randomRW = random();
      int fieldSize = randomRW.maxLimit() - limit();
      if (length != fieldSize) {
        throw new IllegalArgumentException(String.format("Invalid length %d for field \"random\", expected %d", length, fieldSize));
      }
      randomRW.set(buffer, offset, length);
      limit(randomRW.build().limit());
      lastFieldSet = INDEX_RANDOM;
      return this;
    }

    public Builder session(Consumer<TlsSessionIdFW.Builder> mutator) {
      assert lastFieldSet == INDEX_SESSION - 1;
      TlsSessionIdFW.Builder sessionRW = this.sessionRW.wrap(buffer(), limit(), maxLimit());
      mutator.accept(sessionRW);
      limit(sessionRW.build().limit());
      lastFieldSet = INDEX_SESSION;
      return this;
    }

    public Builder session(TlsSessionIdFW field) {
      assert lastFieldSet == INDEX_SESSION - 1;
      int newLimit = limit() + field.sizeof();
      checkLimit(newLimit, maxLimit());
      buffer().putBytes(limit(), field.buffer(), field.offset(), field.sizeof());
      limit(newLimit);
      lastFieldSet = INDEX_SESSION;
      return this;
    }

    public Builder suites(Consumer<TlsCipherSuitesFW.Builder> mutator) {
      if (lastFieldSet < INDEX_SESSION) {
        session(b -> { });
      }
      assert lastFieldSet == INDEX_SUITES - 1;
      TlsCipherSuitesFW.Builder suitesRW = this.suitesRW.wrap(buffer(), limit(), maxLimit());
      mutator.accept(suitesRW);
      limit(suitesRW.build().limit());
      lastFieldSet = INDEX_SUITES;
      return this;
    }

    public Builder suites(TlsCipherSuitesFW field) {
      if (lastFieldSet < INDEX_SESSION) {
        session(b -> { });
      }
      assert lastFieldSet == INDEX_SUITES - 1;
      int newLimit = limit() + field.sizeof();
      checkLimit(newLimit, maxLimit());
      buffer().putBytes(limit(), field.buffer(), field.offset(), field.sizeof());
      limit(newLimit);
      lastFieldSet = INDEX_SUITES;
      return this;
    }

    public Builder methods(Consumer<TlsCompressionMethodsFW.Builder> mutator) {
      if (lastFieldSet < INDEX_SUITES) {
        suites(b -> { });
      }
      assert lastFieldSet == INDEX_METHODS - 1;
      TlsCompressionMethodsFW.Builder methodsRW = this.methodsRW.wrap(buffer(), limit(), maxLimit());
      mutator.accept(methodsRW);
      limit(methodsRW.build().limit());
      lastFieldSet = INDEX_METHODS;
      return this;
    }

    public Builder methods(TlsCompressionMethodsFW field) {
      if (lastFieldSet < INDEX_SUITES) {
        suites(b -> { });
      }
      assert lastFieldSet == INDEX_METHODS - 1;
      int newLimit = limit() + field.sizeof();
      checkLimit(newLimit, maxLimit());
      buffer().putBytes(limit(), field.buffer(), field.offset(), field.sizeof());
      limit(newLimit);
      lastFieldSet = INDEX_METHODS;
      return this;
    }

    @Override
    public Builder wrap(MutableDirectBuffer buffer, int offset, int maxLimit) {
      super.wrap(buffer, offset, maxLimit);
      lastFieldSet = -1;
      limit(offset);
      return this;
    }

    @Override
    public Builder wrap(ArrayFW.Builder<?, ?, ?> array) {
      super.wrap(array);
      lastFieldSet = -1;
      return this;
    }

    @Override
    public Builder rewrap() {
      super.rewrap();
      return this;
    }

    @Override
    public Builder set(TlsHandshakeClientHelloFW value) {
      super.set(value);
      lastFieldSet = FIELD_COUNT - 1;
      return this;
    }

    @Override
    public TlsHandshakeClientHelloFW build() {
      if (lastFieldSet < INDEX_METHODS) {
        methods(b -> { });
      }
      assert lastFieldSet == FIELD_COUNT - 1;
      lastFieldSet = -1;
      return super.build();
    }
  }
}
